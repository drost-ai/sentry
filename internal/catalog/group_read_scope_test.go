package catalog

import (
	"context"
	"errors"
	"testing"
)

func TestNativeReadScopeInstallationCannotCrossActiveTransaction(t *testing.T) {
	var scopes GroupReadScopes
	ctx, old, err := scopes.Enter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	factoryCalls, releases := 0, 0
	factory := func(parent context.Context) (context.Context, func(), error) {
		factoryCalls++
		return parent, func() { releases++ }, nil
	}
	if err := scopes.Install(factory); err == nil {
		t.Fatal("installed across an old transaction")
	}
	old()
	old()
	if err := scopes.Install(factory); err != nil {
		t.Fatal(err)
	}
	if err := scopes.Install(factory); err == nil {
		t.Fatal("replaced live factory")
	}
	_, end, err := scopes.Enter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 {
		t.Fatal("transaction bypassed installed factory", factoryCalls)
	}
	end()
	end()
	if releases != 1 || scopes.active != 0 {
		t.Fatal("scope release leaked or doubled", releases, scopes.active)
	}
}

func TestNativeReadScopeFactoryFailureAndCancellationReleaseAdmission(t *testing.T) {
	var scopes GroupReadScopes
	refused := errors.New("factory refused")
	released := false
	if err := scopes.Install(func(parent context.Context) (context.Context, func(), error) {
		return parent, func() { released = true }, refused
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scopes.Enter(context.Background()); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if !released || scopes.active != 0 {
		t.Fatal("failed admission leaked", released, scopes.active)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := scopes.Enter(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if scopes.active != 0 {
		t.Fatal("cancelled admission retained state")
	}
}
