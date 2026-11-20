package sizing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform/sizing/contract"
)

// BuildReportRequest serves the installer using only the supplied sizing
// documents and the read-only aggregate store.
func BuildReportRequest(ctx context.Context, dir string, input io.Reader) (Report, error) {
	var request sizingcontract.ReportRequest
	if err := decodeBounded(input, 3*sizingcontract.DocumentMaxBytes, &request); err != nil {
		return Report{}, err
	}
	if request.GeneratedAt.IsZero() {
		return Report{}, errors.New("sizing report request requires a generation timestamp")
	}
	if err := validatePlan(request.Plan); err != nil {
		return Report{}, err
	}
	var review Review
	if err := decodeBounded(bytes.NewReader(request.Review), maxInputBytes, &review); err != nil {
		return Report{}, fmt.Errorf("read sizing review: %w", err)
	}
	review, err := validateReview(review, request.Plan)
	if err != nil {
		return Report{}, err
	}
	var inventory *contract.StorageInventory
	if len(request.Inventory) != 0 {
		var input contract.StorageInventory
		if err := decodeBounded(bytes.NewReader(request.Inventory), maxInputBytes, &input); err != nil {
			return Report{}, errors.New("read storage inventory")
		}
		inventory, err = validateStorageInventory(input, request.Plan)
		if err != nil {
			return Report{}, err
		}
	}
	return BuildReport(ctx, dir, request.Plan, review, request.GeneratedAt, inventory)
}
