// Package openbao is the "openbao-kv2" SecretStore: OpenBao or Vault KV v2 with
// check-and-set writes, keyed fingerprints through transit, and login with a
// workload JWT or an AppRole.
package openbao

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this store.
const Type = "openbao-kv2"

// configKeys are the keys a registry entry may set. None of them is a secret:
// secrets come from a file or an environment variable the entry names.
var configKeys = map[string]bool{
	"address": true, "mount": true, "namespace": true, "ca_file": true, "allow_plaintext": true,
	"transit_mount": true, "hmac_key": true, "hmac_key_version": true,
	"auth": true, "auth_mount": true, "role": true, "jwt_file": true,
	"role_id": true, "secret_id_file": true, "secret_id_env": true,
	"token_file": true, "token_env": true,
}

// Store is one KV v2 mount on one server.
type Store struct {
	c          *client
	mount      string
	transit    string
	hmacKey    string
	hmacKeyVer int
}

var _ plugin.SecretStore = (*Store)(nil)

// New builds a store from a registry entry's config. It does not connect.
func New(cfg map[string]string) (*Store, error) {
	var unknown []string
	for k := range cfg {
		if !configKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s: unknown config: %s", Type, strings.Join(unknown, ", "))
	}
	base, err := checkAddress(cfg["address"], cfg["allow_plaintext"] == "true")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Type, err)
	}
	if _, err := apiPath(cfg["mount"]); err != nil {
		return nil, fmt.Errorf("%s: mount: %w", Type, err)
	}
	hc, err := newHTTPClient(cfg["ca_file"])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Type, err)
	}
	a, err := newAuth(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Type, err)
	}
	s := &Store{
		c:     &client{base: base, namespace: cfg["namespace"], hc: hc, auth: a, now: wall},
		mount: cfg["mount"], transit: or(cfg["transit_mount"], "transit"), hmacKey: cfg["hmac_key"], hmacKeyVer: 1,
	}
	if v := cfg["hmac_key_version"]; v != "" {
		if s.hmacKeyVer, err = strconv.Atoi(v); err != nil || s.hmacKeyVer < 1 {
			return nil, fmt.Errorf("%s: hmac_key_version: want a number from 1", Type)
		}
	}
	return s, nil
}

// wall is the time without Go's monotonic reading, which stands still while
// the machine sleeps. Tokens do not.
func wall() time.Time { return time.Now().Round(0) }

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func newAuth(cfg map[string]string) (auth, error) {
	need := func(k string) error {
		if cfg[k] == "" {
			return fmt.Errorf("auth %s needs %s", cfg["auth"], k)
		}
		return nil
	}
	a := auth{method: cfg["auth"], role: cfg["role"], roleID: cfg["role_id"]}
	switch a.method {
	case "kubernetes-jwt":
		a.mount = or(cfg["auth_mount"], "kubernetes")
		a.secret = fromFile(or(cfg["jwt_file"], k8sTokenFile))
		return a, need("role")
	case "jwt":
		a.mount = or(cfg["auth_mount"], "jwt")
		a.secret = fromFile(cfg["jwt_file"])
		return a, errors.Join(need("role"), need("jwt_file"))
	case "approle":
		a.mount = or(cfg["auth_mount"], "approle")
		if err := need("role_id"); err != nil {
			return a, err
		}
		var err error
		a.secret, err = fileOrEnv(cfg, "secret_id")
		return a, err
	case "token":
		var err error
		a.secret, err = fileOrEnv(cfg, "token")
		return a, err
	}
	return a, errors.New("auth: want kubernetes-jwt, jwt, approle or token")
}

func fileOrEnv(cfg map[string]string, what string) (func() ([]byte, error), error) {
	file, env := cfg[what+"_file"], cfg[what+"_env"]
	switch {
	case (file == "") == (env == ""):
		return nil, fmt.Errorf("auth %s needs one of %s_file or %s_env", cfg["auth"], what, what)
	case file != "":
		return fromFile(file), nil
	}
	return func() ([]byte, error) {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty", env)
		}
		return []byte(v), nil
	}, nil
}

// fromFile reads at every login, because projected tokens are replaced on disk.
func fromFile(path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if b = bytes.TrimSpace(b); len(b) == 0 {
			return nil, fmt.Errorf("%s is empty", path)
		}
		return b, nil
	}
}

// Close gives back the login token. Static tokens are left alone.
func (s *Store) Close(ctx context.Context) error { return s.c.close(ctx) }

type kvMeta struct {
	Version      int       `json:"version"`
	CreatedTime  time.Time `json:"created_time"`
	DeletionTime string    `json:"deletion_time"`
	Destroyed    bool      `json:"destroyed"`
}

type kvData struct {
	Data     map[string]json.RawMessage `json:"data"`
	Metadata kvMeta                     `json:"metadata"`
}

// readPath returns all fields of a path at a version (0 = current). When the
// version exists but is deleted, it returns ErrNotFound with the version set.
func (s *Store) readPath(ctx context.Context, path string, version int) (kvData, error) {
	var r struct {
		Data kvData `json:"data"`
	}
	p, err := apiPath(s.mount, "data", path)
	if err != nil {
		return kvData{}, err
	}
	if version > 0 {
		p += "?version=" + strconv.Itoa(version)
	}
	b, err := s.c.do(ctx, http.MethodGet, p, nil, &r)
	if errors.Is(err, plugin.ErrNotFound) {
		_ = json.Unmarshal(b, &r) // deleted versions answer 404 with metadata
		r.Data.Data = nil
		return r.Data, plugin.ErrNotFound
	}
	if err != nil {
		return kvData{}, err
	}
	if r.Data.Data == nil {
		return r.Data, plugin.ErrNotFound
	}
	return r.Data, nil
}

func (s *Store) field(d kvData, name string) ([]byte, error) {
	raw, ok := d.Data[name]
	if !ok {
		return nil, fmt.Errorf("field %q: %w", name, plugin.ErrNotFound)
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return nil, fmt.Errorf("field %q does not hold a string", name)
	}
	return []byte(v), nil
}

// Read implements plugin.SecretStore.
func (s *Store) Read(ctx context.Context, ref plugin.CopyRef) (plugin.Secret, error) {
	return s.ReadVersion(ctx, ref, 0)
}

// ReadVersion implements plugin.SecretStore.
func (s *Store) ReadVersion(ctx context.Context, ref plugin.CopyRef, version int) (plugin.Secret, error) {
	d, err := s.readPath(ctx, ref.Path, version)
	if err != nil {
		return plugin.Secret{}, err
	}
	v, err := s.field(d, ref.Field)
	if err != nil {
		return plugin.Secret{}, err
	}
	return plugin.Secret{Value: v, Version: d.Metadata.Version}, nil
}

// Write implements plugin.SecretStore.
func (s *Store) Write(ctx context.Context, path string, fields []string, value []byte, cas int) (int, error) {
	raw, err := json.Marshal(string(value))
	if err != nil {
		return 0, errors.New("encode value")
	}
	set := map[string]json.RawMessage{}
	for _, f := range fields {
		set[f] = raw
	}
	return s.update(ctx, path, set, cas)
}

// Rollback implements plugin.SecretStore.
func (s *Store) Rollback(ctx context.Context, path string, fields []string, version, cas int) (int, error) {
	if version < 1 {
		return 0, fmt.Errorf("version %d: %w", version, plugin.ErrNotFound)
	}
	old, err := s.readPath(ctx, path, version)
	if err != nil {
		return 0, fmt.Errorf("version %d: %w", version, err)
	}
	set := map[string]json.RawMessage{}
	for _, f := range fields {
		raw, ok := old.Data[f]
		if !ok {
			return 0, fmt.Errorf("version %d, field %q: %w", version, f, plugin.ErrNotFound)
		}
		set[f] = raw
	}
	return s.update(ctx, path, set, cas)
}

// update changes only the named fields. It reads the other fields at exactly
// the version it then checks in the write, so a write in between is a conflict
// and nothing is lost. (KV's PATCH would need one more right in the policy.)
func (s *Store) update(ctx context.Context, path string, set map[string]json.RawMessage, cas int) (int, error) {
	if len(set) == 0 {
		return 0, errors.New("no field to write")
	}
	cur, err := s.readPath(ctx, path, 0)
	switch {
	case errors.Is(err, plugin.ErrNotFound) && cur.Metadata.Version == cas && cas == 0:
		cur.Data = map[string]json.RawMessage{}
	case errors.Is(err, plugin.ErrNotFound) && cur.Metadata.Version == cas:
		return 0, fmt.Errorf("current version is deleted: %w", err)
	case errors.Is(err, plugin.ErrNotFound):
		return 0, plugin.ErrCASConflict
	case err != nil:
		return 0, err
	case cur.Metadata.Version != cas:
		return 0, fmt.Errorf("current version is %d, expected %d: %w", cur.Metadata.Version, cas, plugin.ErrCASConflict)
	}
	for k, v := range set {
		cur.Data[k] = v
	}
	return s.put(ctx, path, cur.Data, cas)
}

func (s *Store) put(ctx context.Context, path string, data any, cas int) (int, error) {
	p, err := apiPath(s.mount, "data", path)
	if err != nil {
		return 0, err
	}
	var r struct {
		Data kvMeta `json:"data"`
	}
	in := map[string]any{"options": map[string]int{"cas": cas}, "data": data}
	if _, err := s.c.do(ctx, http.MethodPost, p, in, &r); err != nil {
		return 0, err
	}
	return r.Data.Version, nil
}

// Metadata implements plugin.SecretStore.
func (s *Store) Metadata(ctx context.Context, path string) (plugin.Metadata, error) {
	p, err := apiPath(s.mount, "metadata", path)
	if err != nil {
		return plugin.Metadata{}, err
	}
	var r struct {
		Data struct {
			CurrentVersion     int       `json:"current_version"`
			OldestVersion      int       `json:"oldest_version"`
			UpdatedTime        time.Time `json:"updated_time"`
			MaxVersions        int       `json:"max_versions"`
			CASRequired        bool      `json:"cas_required"`
			DeleteVersionAfter string    `json:"delete_version_after"`
		} `json:"data"`
	}
	if _, err := s.c.do(ctx, http.MethodGet, p, nil, &r); err != nil {
		return plugin.Metadata{}, err
	}
	d := r.Data
	after, _ := time.ParseDuration(or(d.DeleteVersionAfter, "0s"))
	return plugin.Metadata{CurrentVersion: d.CurrentVersion, OldestVersion: d.OldestVersion, UpdatedAt: d.UpdatedTime,
		MaxVersions: d.MaxVersions, CASRequired: d.CASRequired, DeleteVersionAfter: after}, nil
}

// HMAC implements fingerprint.Keyed with transit/hmac. The key version is
// pinned: rotating the transit key must not change every fingerprint.
func (s *Store) HMAC(ctx context.Context, data []byte) (string, error) {
	if s.hmacKey == "" {
		return "", errors.New("the store has no hmac_key configured")
	}
	p, err := apiPath(s.transit, "hmac", s.hmacKey)
	if err != nil {
		return "", err
	}
	var r struct {
		Data struct {
			HMAC string `json:"hmac"`
		} `json:"data"`
	}
	in := map[string]any{"input": base64.StdEncoding.EncodeToString(data), "algorithm": "sha2-256", "key_version": s.hmacKeyVer}
	if _, err := s.c.do(ctx, http.MethodPost, p, in, &r); err != nil {
		return "", err
	}
	b64, ok := strings.CutPrefix(r.Data.HMAC, fmt.Sprintf("vault:v%d:", s.hmacKeyVer))
	sum, err := base64.StdEncoding.DecodeString(b64)
	if !ok || err != nil || len(sum) != 32 {
		return "", errors.New("transit did not answer with a sha2-256 hmac of the configured key version")
	}
	return hex.EncodeToString(sum), nil
}

// GetDoc, PutDoc and DestroyDoc store molt's own documents (run state) in the
// same mount. Version 0 with ErrNotFound means the path was never written;
// ErrNotFound with another version means that the document was destroyed.

// GetDoc decodes a document into out and returns its version.
func (s *Store) GetDoc(ctx context.Context, path string, out any) (int, error) {
	d, err := s.readPath(ctx, path, 0)
	if err != nil {
		return d.Metadata.Version, err
	}
	raw, ok := d.Data["doc"]
	if !ok || json.Unmarshal(raw, out) != nil {
		return d.Metadata.Version, errors.New("not a molt document")
	}
	return d.Metadata.Version, nil
}

// PutDoc writes a document with check-and-set and returns the new version.
func (s *Store) PutDoc(ctx context.Context, path string, doc any, cas int) (int, error) {
	return s.put(ctx, path, map[string]any{"doc": doc}, cas)
}

// DestroyDoc removes the contents of a document for good, up to and including
// a version. The version count goes on, so neither a delete nor a write that
// arrives late can touch what is written after this.
func (s *Store) DestroyDoc(ctx context.Context, path string, version int) error {
	p, err := apiPath(s.mount, "destroy", path)
	if err != nil {
		return err
	}
	var versions []int
	for v := max(1, version-99); v <= version; v++ {
		versions = append(versions, v)
	}
	if len(versions) == 0 {
		return nil
	}
	_, err = s.c.do(ctx, http.MethodPost, p, map[string]any{"versions": versions}, nil)
	return err
}
