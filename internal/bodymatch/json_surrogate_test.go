package bodymatch_test

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// A JSON string may hold half of a UTF-16 surrogate pair as an escape. This
// decoder puts U+FFFD in its place; another parser gives the application the
// lone surrogate, which is not text and fails where it is next encoded. An
// allowlist that judged the harmless replacement let through a request that
// made an application leak its error. Such a body is two things to two
// readers, and is left undecided.
func TestAStringWithHalfASurrogatePairIsUndecided(t *testing.T) {
	const malformed = contract.InspectMalformedJSON
	key := func(onIndeterminate string) func(*contract.CompiledBody) {
		return func(b *contract.CompiledBody) {
			b.OnIndeterminate = onIndeterminate
			b.JSON = []contract.JSONCondition{{Path: "storage_key", Op: "not_regex", Value: `users/[0-9a-f]{4}/[0-9a-f]{4}_[^/\\[:cntrl:]]+`}}
		}
	}
	m := compiled(t, contract.BodyIndeterminateDeny, key(contract.BodyIndeterminateDeny))
	for _, c := range []bodyCase{
		{"a conforming key", jsonType, `{"storage_key":"users/0a1b/2c3d_photo.jpg"}`, noMatch, ""},
		{"a key that does not conform", jsonType, `{"storage_key":"users/0a1b/../x"}`, match, ""},
		// What got past: the replacement character conforms, the lone surrogate does not survive the application.
		{"a high surrogate alone", jsonType, `{"storage_key":"users/0a1b/2c3d_a\ud800.jpg"}`, undecide, malformed},
		{"a low surrogate alone", jsonType, `{"storage_key":"users/0a1b/2c3d_a\udfff.jpg"}`, undecide, malformed},
		{"in capitals", jsonType, `{"storage_key":"users/0a1b/2c3d_a\uD800.jpg"}`, undecide, malformed},
		{"a high surrogate at the end of the string", jsonType, `{"storage_key":"users/0a1b/2c3d_a\ud83d"}`, undecide, malformed},
		{"a high surrogate before another character", jsonType, `{"storage_key":"users/0a1b/2c3d_\ud83dA.jpg"}`, undecide, malformed},
		{"a high surrogate before an escape that is no low one", jsonType, `{"storage_key":"users/0a1b/2c3d_\ud83dA.jpg"}`, undecide, malformed},
		{"two high surrogates", jsonType, `{"storage_key":"users/0a1b/2c3d_\ud83d😀.jpg"}`, undecide, malformed},
		{"the pair the wrong way round", jsonType, `{"storage_key":"users/0a1b/2c3d_\ude00\ud83d.jpg"}`, undecide, malformed},
		{"in another field", jsonType, `{"note":"\ud800","storage_key":"users/0a1b/2c3d_photo.jpg"}`, undecide, malformed},
		{"in a key", jsonType, `{"\udc00":1,"storage_key":"users/0a1b/2c3d_photo.jpg"}`, undecide, malformed},
		{"with no content type", "", `{"storage_key":"users/0a1b/2c3d_a\ud800.jpg"}`, undecide, malformed},
		// A whole pair is one character, and text: it is judged like any other.
		{"a whole pair", jsonType, `{"storage_key":"users/0a1b/2c3d_😀.jpg"}`, noMatch, ""},
		{"two whole pairs", jsonType, `{"storage_key":"users/0a1b/2c3d_😀😁.jpg"}`, noMatch, ""},
		{"the character itself, not escaped", jsonType, "{\"storage_key\":\"users/0a1b/2c3d_\U0001F600.jpg\"}", noMatch, ""},
		// A backslash that is itself escaped starts no escape: these six characters are text.
		{"the letters of an escape, as text", jsonType, `{"storage_key":"users/0a1b/2c3d_photo.jpg","note":"\\ud800"}`, noMatch, ""},
		{"an escaped backslash and then a lone surrogate", jsonType, `{"note":"\\\ud800","storage_key":"users/0a1b/2c3d_photo.jpg"}`, undecide, malformed},
		{"an escaped quote does not end the string", jsonType, `{"note":"\"\ud800","storage_key":"users/0a1b/2c3d_photo.jpg"}`, undecide, malformed},
		{"what looks like an escape outside any string is not JSON", jsonType, `{"storage_key":"users/0a1b/2c3d_photo.jpg"}\ud800`, undecide, malformed},
		{"other escapes", jsonType, `{"note":"aA\n\té","storage_key":"users/0a1b/2c3d_photo.jpg"}`, noMatch, ""},
	} {
		c.run(t, m)
	}
	// A clause that lets what it cannot decide pass says so, as for any undecided body.
	passing := compiled(t, contract.BodyIndeterminatePass, key(contract.BodyIndeterminatePass))
	bodyCase{"undecided, under a clause that passes", jsonType, `{"storage_key":"users/0a1b/2c3d_a\ud800.jpg"}`, undecide, malformed}.run(t, passing)
}
