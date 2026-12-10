package contract

import (
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"

	v1 "github.com/drost-ai/sentry/internal/contract/v1"
	"github.com/drost-ai/sentry/internal/schema"
)

// SchemaBaseURI is the $id namespace of published schemas. It is an
// identifier, not a fetchable location.
const SchemaBaseURI = "urn:drost:sentry:schema:"

// PublishedSchemas maps file names under schemas/ to the type they describe.
// Formats that gained a v2 in E02 keep their v1 schema generated from the
// frozen E01 shapes in internal/contract/v1, so it stays exactly as E01
// published it.
var PublishedSchemas = map[string]any{
	"sensor-custody-batch.v1.schema.json":   SensorCustodyBatchData{},
	"deletion-receipt.v1.schema.json":       DeletionReceipt{},
	"metadata-history.v1.schema.json":       MetadataHistory{},
	"producer-record.v1.schema.json":        v1.ProducerRecord{},
	"producer-record.v2.schema.json":        ProducerRecord{},
	"observation.v1.schema.json":            Observation{},
	"raw-evidence.v1.schema.json":           RawEvidence{},
	"event.v1.schema.json":                  Event{},
	"event-page.v1.schema.json":             EventPage{},
	"incident-revision.v1.schema.json":      IncidentRevision{},
	"request-features.v1.schema.json":       RequestFeatures{},
	"assessment-request.v1.schema.json":     AssessmentRequest{},
	"assessment.v1.schema.json":             Assessment{},
	"investigation-request.v1.schema.json":  InvestigationRequest{},
	"investigation.v1.schema.json":          Investigation{},
	"target-config.v1.schema.json":          v1.TargetConfig{},
	"target-config.v2.schema.json":          TargetConfig{},
	"grant-spec.v1.schema.json":             GrantSpec{},
	"grant.v1.schema.json":                  Grant{},
	"principal.v1.schema.json":              Principal{},
	"action-request.v1.schema.json":         v1.ActionRequest{},
	"action-request.v2.schema.json":         ActionRequest{},
	"action.v1.schema.json":                 Action{},
	"impact-preview.v1.schema.json":         ImpactPreview{},
	"gateway-policy.v1.schema.json":         GatewayPolicy{},
	"policy-set.v1.schema.json":             PolicySet{},
	"executor-ack.v1.schema.json":           v1.ExecutorAck{},
	"executor-ack.v2.schema.json":           ExecutorAck{},
	"capabilities.v1.schema.json":           Capabilities{},
	"error.v1.schema.json":                  ErrorBody{},
	"endpoint-snapshot.v1.schema.json":      EndpointSnapshot{},
	"transaction.v1.schema.json":            TransactionView{},
	"gateway-membership.v1.schema.json":     GatewayMembership{},
	"producer-batch.v1.schema.json":         ProducerBatch{},
	"producer-batch-receipt.v1.schema.json": ProducerBatchReceipt{},
	"custody-status.v1.schema.json":         CustodyStatus{},
	"retention-policy.v1.schema.json":       RetentionPolicySpec{},
	"retention-plan.v1.schema.json":         RetentionPlan{},
	"hold.v1.schema.json":                   Hold{},
	"preservation-job.v1.schema.json":       PreservationJob{},
	"backup-manifest.v1.schema.json":        BackupManifest{},
	// E05 sensor evidence.
	"sensor-record.v1.schema.json":          SensorRecord{},
	"sensor-batch.v1.schema.json":           SensorBatch{},
	"sensor-observation.v2.schema.json":     SensorObservation{},
	"sensor-raw-evidence.v1.schema.json":    SensorRawEvidence{},
	"sensor-source.v1.schema.json":          SensorSource{},
	"sensor-coverage.v1.schema.json":        SensorCoverage{},
	"sensor-enrollment.v1.schema.json":      SensorEnrollment{},
	"sensor-enroll-result.v1.schema.json":   SensorEnrollResult{},
	"detection-rule-request.v1.schema.json": DetectionRuleRequest{},
	"detection-rule.v1.schema.json":         DetectionRule{},
	"route-shapes.v1.schema.json":           RouteShapeSnapshot{},
}

// StandaloneSchema returns the published schema document for a file name.
func StandaloneSchema(file string) schema.Schema {
	return schema.Standalone(SchemaBaseURI+strings.TrimSuffix(file, ".schema.json"), PublishedSchemas[file])
}

var pathParamSchemas = map[string]schema.Schema{
	"evidence_id":      {"type": "string", "pattern": EvidenceIDPattern},
	"incident_id":      {"type": "string", "pattern": IncidentIDPattern},
	"revision":         {"type": "integer", "minimum": 1},
	"assessment_id":    {"type": "string", "pattern": AssessmentIDPattern},
	"investigation_id": {"type": "string", "pattern": InvestigationPattern},
	"action_id":        {"type": "string", "pattern": ActionIDPattern},
	"rule_id":          {"type": "string", "pattern": DetectionRuleIDPattern},
	"principal_id":     {"type": "string", "pattern": PrincipalIDPattern},
	"grant_id":         {"type": "string", "pattern": GrantIDPattern},
	"target":           {"type": "string", "pattern": NamePattern},
	"binding":          {"type": "string", "pattern": NamePattern},
	"epoch":            {"type": "string", "pattern": EpochPattern},
	"sequence":         {"type": "integer", "minimum": 1},
	"part":             {"type": "string", "enum": []any{PartRequestBody, PartResponseBody, PartUpgradeClient, PartUpgradeServer}},
	"request_id":       {"type": "string", "pattern": RequestIDPattern},
	"restoration_id":   {"type": "string", "pattern": RestorationIDPattern},
	"plan_id":          {"type": "string", "pattern": RetentionPlanPattern},
	"hold_id":          {"type": "string", "pattern": HoldIDPattern},
	"job_id":           {"type": "string", "pattern": PreservationIDPattern},
}

// PathParams returns the {param} names of a route path in order.
func PathParams(path string) []string {
	var params []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			params = append(params, seg[1:len(seg)-1])
		}
	}
	return params
}

func plane(path string) string {
	switch {
	case strings.HasPrefix(path, "/v1/admin/"):
		return "admin"
	case strings.HasPrefix(path, "/v1/producer/"):
		return "producer"
	case strings.HasPrefix(path, "/v1/executor/"):
		return "executor"
	case strings.HasPrefix(path, "/v1/actions"):
		return "actions"
	}
	return "public"
}

// OpenAPI builds the OpenAPI 3.1 document for Routes.
func OpenAPI(version string) schema.Schema {
	g := schema.NewGenerator("#/components/schemas/")
	errorRef := g.Ref(reflect.TypeOf(ErrorBody{}))
	paths := schema.Schema{}
	for _, route := range Routes {
		op := schema.Schema{
			"operationId":    route.ID,
			"summary":        route.Summary,
			"tags":           []any{plane(route.Path)},
			"security":       []any{schema.Schema{"bearerToken": []any{}}},
			"x-sentry-roles": stringsToAny(route.Roles),
		}
		if route.Credential != "" {
			// Authenticated by a credential in the request body, not a
			// bearer token.
			op["security"] = []any{}
			op["x-sentry-credential"] = route.Credential
		}
		var params []any
		for _, name := range PathParams(route.Path) {
			s, ok := pathParamSchemas[name]
			if !ok {
				panic("contract: undocumented path parameter " + name)
			}
			params = append(params, schema.Schema{"name": name, "in": "path", "required": true, "schema": s})
		}
		for _, q := range route.Query {
			params = append(params, schema.Schema{"name": q.Name, "in": "query", "required": q.Required, "description": q.Description, "schema": schema.Schema{"type": q.Type}})
		}
		if route.ID == "uploadBlob" {
			params = append(params, schema.Schema{"name": "Sentry-Content-SHA256", "in": "header", "required": true, "description": "Lowercase hex SHA-256 of the streamed bytes", "schema": schema.Schema{"type": "string", "pattern": "^[0-9a-f]{64}$"}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		switch {
		case route.Request != nil:
			op["requestBody"] = schema.Schema{"required": true, "content": schema.Schema{"application/json": schema.Schema{"schema": g.Ref(reflect.TypeOf(route.Request))}}}
		case route.RawBody != "" && !route.RawResponse:
			op["requestBody"] = schema.Schema{"required": true, "content": schema.Schema{route.RawBody: schema.Schema{"schema": schema.Schema{"type": "string", "format": "binary"}}}}
		}
		responses := schema.Schema{}
		if route.Unavailable {
			op["x-sentry-status"] = StatusUnavailable
		} else {
			success := schema.Schema{"description": http.StatusText(route.Status)}
			switch {
			case route.RawResponse:
				success["content"] = schema.Schema{route.RawBody: schema.Schema{"schema": schema.Schema{"type": "string", "format": "binary"}}}
			case route.Response != nil:
				success["content"] = schema.Schema{"application/json": schema.Schema{"schema": g.Ref(reflect.TypeOf(route.Response))}}
			}
			responses[fmt.Sprint(route.Status)] = success
		}
		byStatus := map[int][]string{}
		for _, code := range DocumentedErrors(route) {
			status := StatusFor(code)
			byStatus[status] = append(byStatus[status], string(code))
		}
		statuses := make([]int, 0, len(byStatus))
		for status := range byStatus {
			statuses = append(statuses, status)
		}
		sort.Ints(statuses)
		for _, status := range statuses {
			codes := byStatus[status]
			sort.Strings(codes)
			responses[fmt.Sprint(status)] = schema.Schema{
				"description":   http.StatusText(status),
				"x-error-codes": stringsToAny(codes),
				"content":       schema.Schema{"application/json": schema.Schema{"schema": errorRef}},
			}
		}
		op["responses"] = responses
		item, _ := paths[route.Path].(schema.Schema)
		if item == nil {
			item = schema.Schema{}
			paths[route.Path] = item
		}
		item[strings.ToLower(route.Method)] = op
	}
	components := schema.Schema{}
	for name, def := range g.Defs() {
		components[name] = def
	}
	return schema.Schema{
		"openapi":           "3.1.0",
		"jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
		"info": schema.Schema{
			"title":       "Drost Sentry platform API",
			"version":     version,
			"description": "Public, producer, executor and admin HTTP API of the Drost Sentry local platform foundation. Generated from internal/contract; do not edit by hand.",
		},
		"servers": []any{schema.Schema{"url": "http://127.0.0.1:18080", "description": "Native local profile default (loopback only)"}},
		"paths":   paths,
		"components": schema.Schema{
			"schemas":         components,
			"securitySchemes": schema.Schema{"bearerToken": schema.Schema{"type": "http", "scheme": "bearer", "description": "Per-principal machine token (sst_<role>_...)"}},
		},
	}
}

func stringsToAny(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}
