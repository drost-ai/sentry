package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"

	v1 "github.com/drost-ai/sentry/internal/contract/v1"
	"github.com/drost-ai/sentry/internal/schema"
)

// Validator is implemented by contract types with semantic checks beyond
// their JSON Schema.
type Validator interface{ Validate() error }

var validators sync.Map // reflect.Type -> *schema.Validator

// ValidatorFor returns the cached schema validator for T's type.
func ValidatorFor(v any) *schema.Validator {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if cached, ok := validators.Load(t); ok {
		return cached.(*schema.Validator)
	}
	doc := schema.Standalone("", reflect.New(t).Elem().Interface())
	validator := schema.NewValidator(doc)
	validators.Store(t, validator)
	return validator
}

// Decode reads at most limit bytes of JSON from r into out. The document is
// validated against the schema generated from out's type (unknown fields,
// missing required fields, patterns, enums and bounds), then strictly decoded,
// then checked by out.Validate() when implemented. Errors are *APIError.
func Decode(r io.Reader, limit int64, out any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return Errorf(ErrInvalidRequest, "could not read request body")
	}
	if int64(len(data)) > limit {
		return Errorf(ErrPayloadTooLarge, "JSON body exceeds %d bytes", limit)
	}
	return DecodeBytes(data, out)
}

// frozenFormats maps a unified contract type to its earlier format versions
// whose schemas are frozen in internal/contract/v1. A document declaring
// such a format is validated against the frozen schema, so an E01 document
// is accepted exactly as E01 published it and cannot carry v2 fields.
var frozenFormats = map[reflect.Type]map[string]any{
	reflect.TypeOf(ProducerRecord{}): {FormatProducerRecord: v1.ProducerRecord{}},
	reflect.TypeOf(ActionRequest{}):  {FormatActionRequest: v1.ActionRequest{}},
	reflect.TypeOf(TargetConfig{}):   {FormatTargetConfig: v1.TargetConfig{}},
	reflect.TypeOf(ExecutorAck{}):    {FormatExecutorAck: v1.ExecutorAck{}},
}

// schemaFor returns the value whose schema validates generic as out: the
// frozen earlier version when generic declares one, otherwise out itself.
func schemaFor(out any, generic any) any {
	t := reflect.TypeOf(out)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if formats, ok := frozenFormats[t]; ok {
		if obj, ok := generic.(map[string]any); ok {
			if f, ok := obj["format"].(string); ok {
				if frozen, ok := formats[f]; ok {
					return frozen
				}
			}
		}
	}
	return out
}

// DecodeBytes is Decode for an in-memory document. Documents of a format
// with a frozen earlier version are validated against that version's schema
// (see frozenFormats) and decoded into the unified type.
func DecodeBytes(data []byte, out any) error {
	generic, err := decodeGeneric(data)
	if err != nil {
		return Errorf(ErrInvalidRequest, "request body is not a single valid JSON document")
	}
	if violations := ValidatorFor(schemaFor(out, generic)).Validate(generic); len(violations) > 0 {
		apiErr := Errorf(ErrSchemaViolation, "request does not match the %s schema", typeName(out))
		for _, v := range violations {
			apiErr.Violations = append(apiErr.Violations, FieldViolation{Path: v.Path, Message: v.Message})
		}
		return apiErr
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return Errorf(ErrSchemaViolation, "request could not be decoded: %s", sanitizeDecodeError(err))
	}
	if v, ok := out.(Validator); ok {
		if err := v.Validate(); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) {
				return apiErr
			}
			return Errorf(ErrInvalidRequest, "%s", err.Error())
		}
	}
	return nil
}

func decodeGeneric(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// ValidateDocument checks an outgoing value against its own schema. Tests use
// it to prove responses match the published contract.
func ValidateDocument(v any) []schema.Violation {
	data, err := json.Marshal(v)
	if err != nil {
		return []schema.Violation{{Path: "/", Message: err.Error()}}
	}
	generic, err := decodeGeneric(data)
	if err != nil {
		return []schema.Violation{{Path: "/", Message: err.Error()}}
	}
	return ValidatorFor(v).Validate(generic)
}

func typeName(v any) string {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Name()
}

// sanitizeDecodeError avoids echoing attacker-controlled values.
func sanitizeDecodeError(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("field %q has the wrong type", typeErr.Field)
	}
	return "invalid structure"
}
