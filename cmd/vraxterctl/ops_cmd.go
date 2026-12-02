package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"google.golang.org/grpc"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func runConfig(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "get" {
		return errors.New("usage: config get")
	}
	resp, err := vraxterv1.NewConfigServiceClient(conn).GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical,
	})
	return printJSON(stdout, resp, err)
}

func runAuditCmd(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: audit <verify|query>")
	}
	cli := vraxterv1.NewAuditServiceClient(conn)
	switch args[0] {
	case "verify":
		resp, err := cli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{TenantId: opt.tenant, VerticalId: opt.vertical})
		return printJSON(stdout, resp, err)
	case "query":
		fs := flag.NewFlagSet("audit query", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var kind string
		var afterSeq uint64
		var limit int
		fs.StringVar(&kind, "kind", "", "Optional audit event kind filter")
		fs.Uint64Var(&afterSeq, "after-seq", 0, "Return entries strictly after sequence")
		fs.IntVar(&limit, "limit", 25, "Max entries to return")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		resp, err := cli.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical,
			Kind: kind, AfterSeq: afterSeq, Limit: int32(limit),
		})
		return printJSON(stdout, resp, err)
	default:
		return fmt.Errorf("unknown audit subcommand %q", args[0])
	}
}

func runSkill(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: skill <list|inspect|load>")
	}
	cli := vraxterv1.NewSkillServiceClient(conn)
	switch args[0] {
	case "list":
		resp, err := cli.ListSkills(ctx, &vraxterv1.ListSkillsRequest{TenantId: opt.tenant, VerticalId: opt.vertical})
		return printJSON(stdout, resp, err)
	case "inspect":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: skill inspect <name>")
		}
		resp, err := cli.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical, Name: args[1],
		})
		return printJSON(stdout, resp, err)
	case "load":
		fs := flag.NewFlagSet("skill load", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var manifestPath, wasmPath string
		fs.StringVar(&manifestPath, "manifest", "", "Path to signed manifest JSON")
		fs.StringVar(&wasmPath, "wasm", "", "Path to compiled .wasm module")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		mBytes, err := os.ReadFile(manifestPath)
		if err != nil {
			return fmt.Errorf("read manifest: %w", err)
		}
		wBytes, err := os.ReadFile(wasmPath)
		if err != nil {
			return fmt.Errorf("read wasm: %w", err)
		}
		resp, err := cli.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical, ManifestJson: mBytes, WasmBytes: wBytes,
		})
		return printJSON(stdout, resp, err)
	default:
		return fmt.Errorf("unknown skill subcommand %q", args[0])
	}
}

func runTopo(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: topo <upsert|blast|get>")
	}
	cli := vraxterv1.NewTopologyServiceClient(conn)
	switch args[0] {
	case "upsert":
		fs := flag.NewFlagSet("topo upsert", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var filePath, rawJSON string
		fs.StringVar(&filePath, "file", "", "Path to topology snapshot JSON")
		fs.StringVar(&rawJSON, "json", "", "Inline topology snapshot JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var data []byte
		if strings.TrimSpace(filePath) != "" {
			var err error
			data, err = os.ReadFile(filePath)
			if err != nil {
				return fmt.Errorf("read snapshot file: %w", err)
			}
		} else {
			data = []byte(rawJSON)
		}
		var snap struct {
			Nodes []struct {
				NodeID        string          `json:"node_id"`
				Kind          string          `json:"kind"`
				ConfigHash    string          `json:"config_hash"`
				Attributes    json.RawMessage `json:"attributes"`
				ExposedPublic bool            `json:"exposed_public"`
			} `json:"nodes"`
			Edges []struct {
				SrcNodeID string `json:"src_node_id"`
				Relation  string `json:"relation"`
				DstNodeID string `json:"dst_node_id"`
			} `json:"edges"`
		}
		if err := json.Unmarshal(data, &snap); err != nil {
			return fmt.Errorf("parse snapshot JSON: %w", err)
		}
		req := &vraxterv1.UpsertSnapshotRequest{TenantId: opt.tenant, VerticalId: opt.vertical}
		for _, n := range snap.Nodes {
			req.Nodes = append(req.Nodes, &vraxterv1.AssetNode{
				NodeId: n.NodeID, Kind: n.Kind, ConfigHash: n.ConfigHash,
				AttributesJson: []byte(n.Attributes), ExposedPublic: n.ExposedPublic,
			})
		}
		for _, e := range snap.Edges {
			req.Edges = append(req.Edges, &vraxterv1.AssetEdge{
				SrcNodeId: e.SrcNodeID, Relation: e.Relation, DstNodeId: e.DstNodeID,
			})
		}
		resp, err := cli.UpsertSnapshot(ctx, req)
		return printJSON(stdout, resp, err)
	case "blast":
		fs := flag.NewFlagSet("topo blast", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var root string
		var depth int
		fs.StringVar(&root, "root", "", "Root node ID")
		fs.IntVar(&depth, "depth", 3, "Max BFS depth (1..16)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if root == "" && fs.NArg() > 0 {
			root = fs.Arg(0)
		}
		resp, err := cli.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical, RootNodeId: root, MaxDepth: int32(depth),
		})
		return printJSON(stdout, resp, err)
	case "get":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: topo get <node-id>")
		}
		resp, err := cli.GetNode(ctx, &vraxterv1.GetNodeRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical, NodeId: args[1],
		})
		return printJSON(stdout, resp, err)
	default:
		return fmt.Errorf("unknown topo subcommand %q", args[0])
	}
}

func runPlaybook(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: playbook <save|promote|search>")
	}
	cli := vraxterv1.NewPlaybookServiceClient(conn)
	switch args[0] {
	case "save":
		fs := flag.NewFlagSet("playbook save", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var title, resolution, tagsCSV, sourceSession string
		fs.StringVar(&title, "title", "", "Playbook title")
		fs.StringVar(&resolution, "resolution", "", "Verified remediation steps")
		fs.StringVar(&tagsCSV, "tags", "", "Comma-separated tags")
		fs.StringVar(&sourceSession, "session", "", "Optional source session ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		resp, err := cli.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical,
			SourceSessionId: sourceSession, Title: title,
			Tags: splitTagsCSV(tagsCSV), Resolution: resolution,
		})
		return printJSON(stdout, resp, err)
	case "promote":
		fs := flag.NewFlagSet("playbook promote", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var sessionID, title, tagsCSV, override string
		fs.StringVar(&sessionID, "session", "", "Closed session ID")
		fs.StringVar(&title, "title", "", "Optional playbook title override")
		fs.StringVar(&tagsCSV, "tags", "", "Comma-separated tags")
		fs.StringVar(&override, "resolution", "", "Optional resolution override")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if sessionID == "" && fs.NArg() > 0 {
			sessionID = fs.Arg(0)
		}
		resp, err := cli.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical,
			SessionId: sessionID, Title: title,
			Tags: splitTagsCSV(tagsCSV), ResolutionOverride: override,
		})
		return printJSON(stdout, resp, err)
	case "search":
		fs := flag.NewFlagSet("playbook search", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var query string
		var limit int
		fs.StringVar(&query, "query", "", "FTS5 search query")
		fs.IntVar(&limit, "limit", 10, "Max results")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if query == "" && fs.NArg() > 0 {
			query = strings.Join(fs.Args(), " ")
		}
		resp, err := cli.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical, Query: query, Limit: int32(limit),
		})
		return printJSON(stdout, resp, err)
	default:
		return fmt.Errorf("unknown playbook subcommand %q", args[0])
	}
}

func splitTagsCSV(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	var out []string
	for _, raw := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(raw); t != "" {
			out = append(out, t)
		}
	}
	return out
}
