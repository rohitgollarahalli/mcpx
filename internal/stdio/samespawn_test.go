package stdio

import (
	"reflect"
	"testing"
)

// spawnFields says, for every Config field, whether sameSpawn must notice a
// change to it. The true fields change what the child process is or does, so a
// reload replaces it; the false ones only change what the gateway reports or
// logs. TestSameSpawnCoversEveryConfigField fails on a field that is missing
// here, so a new field forces the author to decide instead of silently
// keeping a stale child.
var spawnFields = map[string]bool{
	"Command":        true,
	"Args":           true,
	"Env":            true,
	"CleanEnv":       true,
	"EnvAllow":       true,
	"Dir":            true,
	"RequestTimeout": true,
	"MaxLineBytes":   true,
	"LimitName":      false,
	"Logger":         false,
	"OnStderr":       false,
	"OnInvalidJSON":  false,
}

func TestSameSpawnCoversEveryConfigField(t *testing.T) {
	typ := reflect.TypeOf(Config{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		affectsSpawn, listed := spawnFields[f.Name]
		if !listed {
			t.Errorf("Config.%s is not in spawnFields: decide whether sameSpawn compares it, then list it", f.Name)
			continue
		}
		var base, changed Config
		if v := differentValue(f.Type); v.IsValid() {
			reflect.ValueOf(&changed).Elem().Field(i).Set(v)
		}
		// A field that affects the spawn must make sameSpawn false, and one
		// that does not must leave it true.
		if got := base.sameSpawn(&changed); got == affectsSpawn {
			if affectsSpawn {
				t.Errorf("sameSpawn ignores Config.%s, so a reload keeps a stale child", f.Name)
			} else {
				t.Errorf("sameSpawn compares Config.%s, so a change to it restarts the child", f.Name)
			}
		}
	}
}

// differentValue returns a value that differs from the zero Config field of
// type t. It is invalid for a type this test cannot build one for.
func differentValue(t reflect.Type) reflect.Value {
	switch t.Kind() {
	case reflect.String:
		return reflect.ValueOf("x").Convert(t)
	case reflect.Bool:
		return reflect.ValueOf(true).Convert(t)
	case reflect.Int, reflect.Int64: // time.Duration
		return reflect.ValueOf(int64(1)).Convert(t)
	case reflect.Slice:
		return reflect.MakeSlice(t, 1, 1)
	case reflect.Map:
		m := reflect.MakeMap(t)
		m.SetMapIndex(reflect.ValueOf("x").Convert(t.Key()), reflect.ValueOf("x").Convert(t.Elem()))
		return m
	}
	return reflect.Value{}
}
