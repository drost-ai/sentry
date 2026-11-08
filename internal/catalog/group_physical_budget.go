package catalog

import (
	"context"
	"errors"
	"time"
)

var ErrGroupPhysicalBusy = errors.New("native group physical lock busy")

type groupPhysicalBudgetKey struct{}

func WithGroupPhysicalLockBudget(ctx context.Context, budget time.Duration) context.Context {
	return context.WithValue(ctx, groupPhysicalBudgetKey{}, budget)
}
func GroupPhysicalLockBudget(ctx context.Context) time.Duration {
	budget, _ := ctx.Value(groupPhysicalBudgetKey{}).(time.Duration)
	return budget
}
