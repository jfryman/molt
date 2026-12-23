// Package none is the consumer that reads the store on every run, so there is
// nothing to refresh.
package none

import (
	"context"

	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this consumer.
const Type = "none"

// Consumer implements plugin.Consumer.
type Consumer struct{}

// Refresh does nothing.
func (Consumer) Refresh(context.Context, plugin.ConsumerRef) (string, error) { return "", nil }
