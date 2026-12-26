package regress

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// require and assert stand in for testify, which would need a change in go.mod.
// A failed require stops the test, a failed assert lets it continue.
var (
	require = checker{stop: true}
	assert  = checker{}
)

type checker struct{ stop bool }

func (c checker) check(t *testing.T, ok bool, problem string, message []any) bool {
	t.Helper()
	if ok {
		return true
	}
	t.Error(problem)
	if len(message) > 0 {
		t.Logf(message[0].(string), message[1:]...)
	}
	if c.stop {
		t.FailNow()
	}
	return false
}

func (c checker) Fail(t *testing.T, problem string) bool {
	t.Helper()
	return c.check(t, false, problem, nil)
}

func (c checker) True(t *testing.T, value bool, message ...any) bool {
	t.Helper()
	return c.check(t, value, "got false, want true", message)
}

func (c checker) NoError(t *testing.T, err error, message ...any) bool {
	t.Helper()
	return c.check(t, err == nil, "unexpected error: "+errorText(err), message)
}

func (c checker) Error(t *testing.T, err error, message ...any) bool {
	t.Helper()
	return c.check(t, err != nil, "got no error, want one", message)
}

func (c checker) ErrorIs(t *testing.T, err, target error, message ...any) bool {
	t.Helper()
	return c.check(t, errors.Is(err, target), "got error: "+errorText(err)+", want: "+errorText(target), message)
}

func (c checker) NotNil(t *testing.T, value any, message ...any) bool {
	t.Helper()
	isNil := value == nil || reflect.ValueOf(value).Kind() == reflect.Pointer && reflect.ValueOf(value).IsNil()
	return c.check(t, !isNil, "got nil", message)
}

func (c checker) Empty(t *testing.T, value string, message ...any) bool {
	t.Helper()
	return c.check(t, value == "", "got a value, want an empty string", message)
}

func (c checker) NotEmpty(t *testing.T, values []uint, message ...any) bool {
	t.Helper()
	return c.check(t, len(values) > 0, "got an empty list", message)
}

func (c checker) Contains(t *testing.T, text, part string, message ...any) bool {
	t.Helper()
	return c.check(t, strings.Contains(text, part), "got: "+text+", want it to contain: "+part, message)
}

func (c checker) Equal(t *testing.T, want, got any, message ...any) bool {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Logf("got: %v, want: %v", got, want)
		return c.check(t, false, "values differ", message)
	}
	return true
}

func (c checker) NotEqual(t *testing.T, first, second any, message ...any) bool {
	t.Helper()
	return c.check(t, !reflect.DeepEqual(first, second), "values are equal", message)
}

func (c checker) NotPanics(t *testing.T, call func(), message ...any) (ok bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Logf("panic: %v", r)
			ok = c.check(t, false, "the call panicked", message)
		}
	}()
	call()
	return true
}

func (c checker) Eventually(t *testing.T, condition func() bool, limit, interval time.Duration, message ...any) bool {
	t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(interval) {
		if condition() {
			return true
		}
	}
	return c.check(t, false, "did not happen within "+limit.String(), message)
}

func errorText(err error) string {
	if err == nil {
		return "none"
	}
	return err.Error()
}
