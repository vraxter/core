package transport

import (
	"context"
	"errors"
	"net"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/kernel"
)

func firstHeaderMD(ctx context.Context, key string) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	vals := md.Get(key)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(vals[0])
}

func mapKernelError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, kernel.ErrPermissionDenied), errors.Is(err, kernel.ErrDenied), errors.Is(err, kernel.ErrAirgapViolation),
		errors.Is(err, kernel.ErrSSRFBlocked), errors.Is(err, kernel.ErrNetworkDenied),
		errors.Is(err, kernel.ErrDNSRebindingDetected), errors.Is(err, kernel.ErrRedirectBlocked),
		errors.Is(err, kernel.ErrRevoked), errors.Is(err, kernel.ErrSecretAccessDenied),
		errors.Is(err, kernel.ErrDelegationEscalation), errors.Is(err, kernel.ErrDelegationInvalid),
		errors.Is(err, kernel.ErrDelegationDepthExceeded):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, kernel.ErrInvalidInput), errors.Is(err, kernel.ErrInvalidConfig),
		errors.Is(err, kernel.ErrInvalidTenant), errors.Is(err, kernel.ErrInvalidVertical),
		errors.Is(err, kernel.ErrSchemaViolation), errors.Is(err, kernel.ErrApprovalInvalidNonce),
		errors.Is(err, kernel.ErrWorkflowInvalid), errors.Is(err, kernel.ErrContractViolation),
		errors.Is(err, kernel.ErrMappingFailed):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, kernel.ErrApprovalNotFound), errors.Is(err, kernel.ErrSecretNotFound),
		errors.Is(err, kernel.ErrSessionNotFound), errors.Is(err, kernel.ErrPlanNotFound),
		errors.Is(err, kernel.ErrObjectiveNotFound), errors.Is(err, kernel.ErrCapabilityNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, kernel.ErrSessionConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, kernel.ErrApprovalExpired), errors.Is(err, kernel.ErrApprovalAlreadyConsumed),
		errors.Is(err, kernel.ErrApprovalTampered), errors.Is(err, kernel.ErrSkillSignatureInvalid),
		errors.Is(err, kernel.ErrSkillHashMismatch), errors.Is(err, kernel.ErrForbiddenImport),
		errors.Is(err, kernel.ErrSessionClosed), errors.Is(err, kernel.ErrSessionExpired),
		errors.Is(err, kernel.ErrPlanTampered), errors.Is(err, kernel.ErrPlanAlreadyResolved),
		errors.Is(err, kernel.ErrCognitiveInvalidOutput), errors.Is(err, kernel.ErrApprovalSignatureInvalid),
		errors.Is(err, kernel.ErrLicenseInvalid), errors.Is(err, kernel.ErrVerticalIncompatible),
		errors.Is(err, kernel.ErrAnchorForkDetected), errors.Is(err, kernel.ErrConfigSignatureInvalid),
		errors.Is(err, kernel.ErrApprovalContextChanged), errors.Is(err, kernel.ErrFourEyesViolation):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, kernel.ErrRateLimited), errors.Is(err, kernel.ErrConcurrencyLimit),
		errors.Is(err, kernel.ErrTokenBudgetExceeded), errors.Is(err, kernel.ErrFuelExhausted),
		errors.Is(err, kernel.ErrMemoryLimitExceeded), errors.Is(err, kernel.ErrQuotaExceeded),
		errors.Is(err, kernel.ErrBudgetExceeded):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, kernel.ErrExecutionTimeout), errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, kernel.ErrCircuitOpen), errors.Is(err, kernel.ErrIdPUnavailable),
		errors.Is(err, kernel.ErrSidecarFailSafe), isUpstreamTransportErr(err):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, kernel.ErrAuditFailure), errors.Is(err, kernel.ErrAuditTampered):
		return status.Error(codes.Internal, "forensic audit ledger failure")
	default:
		return status.Error(codes.Internal, "internal kernel error")
	}
}

func isUpstreamTransportErr(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection refused") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "dial tcp") ||
		strings.Contains(low, "cognitive") && strings.Contains(low, "unavailable")
}
