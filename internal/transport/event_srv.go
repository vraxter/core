package transport

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type eventService struct {
	vraxterv1.UnimplementedEventServiceServer
	backend Backend
	hub     *TelemetryHub
}

func (s *eventService) IngestEvent(ctx context.Context, req *vraxterv1.IngestEventRequest) (*vraxterv1.IngestEventResponse, error) {
	if req == nil || req.GetEvent() == nil {
		return nil, status.Error(codes.InvalidArgument, "event payload is required")
	}
	in := req.GetEvent()
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.EventService/IngestEvent", in.GetTenantId(), in.GetVerticalId())
	if err != nil {
		return nil, err
	}

	evID := strings.TrimSpace(in.GetId())
	if strings.HasPrefix(strings.ToLower(evID), "obj-") {
		return nil, status.Error(codes.InvalidArgument, "event id prefix 'obj-' is reserved for objectives")
	}
	if evID == "" {
		id, uErr := uuid.NewV7()
		if uErr != nil {
			return nil, status.Error(codes.Internal, "failed generating event id")
		}
		evID = id.String()
	}
	ts := time.Now().UTC()
	if in.GetTimestampUnixNs() > 0 {
		ts = time.Unix(0, in.GetTimestampUnixNs()).UTC()
	}
	payload := json.RawMessage(in.GetPayloadJson())
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	ev := kernel.Event{
		ID:         evID,
		TenantID:   tenant,
		VerticalID: vertical,
		SessionID:  in.GetSessionId(),
		Source:     in.GetSource(),
		Kind:       in.GetKind(),
		Timestamp:  ts,
		Payload:    payload,
		Metadata:   in.GetMetadata(),
	}
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		return nil, mapKernelError(err)
	}

	if req.GetSync() {
		results, err := s.backend.ProcessEventSync(ctx, ev)
		if err != nil {
			return nil, mapKernelError(err)
		}
		protoRes := make([]*vraxterv1.ActionResult, 0, len(results))
		for _, r := range results {
			protoRes = append(protoRes, actionResultToProto(r))
		}
		return &vraxterv1.IngestEventResponse{
			EventId:  ev.ID,
			Accepted: true,
			Results:  protoRes,
		}, nil
	}

	if err := s.backend.SubmitEvent(ctx, ev); err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.IngestEventResponse{
		EventId:  ev.ID,
		Accepted: true,
	}, nil
}

func (s *eventService) SubscribeTelemetry(req *vraxterv1.SubscribeTelemetryRequest, stream vraxterv1.EventService_SubscribeTelemetryServer) error {
	ctx := stream.Context()
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.EventService/SubscribeTelemetry", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return err
	}
	ch, cancel := s.hub.SubscribePrincipal(tenant, vertical, id.Principal.ID)
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(&vraxterv1.SubscribeTelemetryResponse{
				Event: &vraxterv1.TelemetryEvent{
					Id:              ev.ID,
					TenantId:        ev.TenantID,
					VerticalId:      ev.VerticalID,
					Kind:            string(ev.Kind),
					TimestampUnixNs: ev.Timestamp.UTC().UnixNano(),
					EventId:         ev.EventID,
					ProposalId:      ev.ProposalID,
					DecisionId:      ev.DecisionID,
					DetailsJson:     ev.Details,
				},
			}); err != nil {
				return err
			}
		}
	}
}

func actionResultToProto(r kernel.ActionResult) *vraxterv1.ActionResult {
	return &vraxterv1.ActionResult{
		ProposalId:       r.ProposalID,
		DecisionId:       r.DecisionID,
		ApprovalId:       r.ApprovalID,
		Status:           string(r.Status),
		OutputJson:       r.Output,
		ErrorCode:        r.ErrorCode,
		ErrorMessage:     r.ErrorMessage,
		FuelConsumed:     r.Usage.FuelConsumed,
		PeakMemoryBytes:  r.Usage.PeakMemoryBytes,
		DiskBytesWritten: r.Usage.DiskBytesWritten,
		DurationNs:       r.Usage.Duration.Nanoseconds(),
	}
}
