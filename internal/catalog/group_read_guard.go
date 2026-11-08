package catalog

import "context"

type groupReadGuardKey struct{}

// WithGroupReadGuard installs a transaction-lifetime admission callback. A
// backend invokes it with the current snapshot's exact binding before reading
// a physical group's contents. Metadata discovery alone does not pin contents.
// It is an internal integration hook, not proof that a supplied binding is
// current. The backend must resolve that binding itself.
func WithGroupReadGuard(ctx context.Context, guard func(GroupState) error) context.Context {
	return context.WithValue(ctx, groupReadGuardKey{}, guard)
}

func CheckGroupRead(ctx context.Context, state GroupState) error {
	if ctx == nil {
		return nil
	}
	if guard, ok := ctx.Value(groupReadGuardKey{}).(func(GroupState) error); ok && guard != nil {
		return guard(state)
	}
	return nil
}
