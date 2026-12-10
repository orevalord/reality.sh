package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"time"
)

const version = "2.0.0"

// Options holds every command-line setting in a form that the scanner uses.
type Options struct {
	Target   string
	Expand   int
	Threads  int
	Timeout  time.Duration
	Top      int
	Port     int
	All      bool
	CSVPath  string
	JSONPath string
}

func main() {
	opt, err := parseOptions()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	uiErr := newUI(os.Stderr)
	uiErr.Banner("SNI SCANNER FOR VLESS XHTTP REALITY", "v"+version)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	ranges, total, err := buildPlan(ctx, opt)
	if err != nil {
		uiErr.Err("%v", err)
		os.Exit(1)
	}
	if len(ranges) == 0 || total == 0 {
		uiErr.Err("No targets to scan.")
		os.Exit(1)
	}

	uiErr.Section("Target selection")
	uiErr.KV("Target:", targetLabel(opt))
	uiErr.KV("Addresses:", strconv.FormatUint(total, 10))
	uiErr.KV("Port:", strconv.Itoa(opt.Port))
	uiErr.KV("Threads:", strconv.Itoa(opt.Threads))
	uiErr.KV("Timeout:", fmt.Sprintf("%d ms", opt.Timeout.Milliseconds()))
	uiErr.KV("Top:", topLabel(opt.Top))
	if opt.CSVPath != "" {
		uiErr.KV("CSV:", opt.CSVPath)
	}
	if opt.JSONPath != "" {
		uiErr.KV("JSON:", opt.JSONPath)
	}

	uiErr.Section("Scan")
	rawResults := runScan(ctx, opt, ranges, total, uiErr)

	uiErr.Section("Ranking")
	results := deduplicate(rawResults, opt.All)
	sortResults(results)
	uiErr.OK("Candidates: %d, after deduplication: %d", len(rawResults), len(results))

	if opt.CSVPath != "" {
		if err := writeCSV(opt.CSVPath, results); err != nil {
			uiErr.Warn("Cannot write CSV: %v", err)
		} else {
			uiErr.OK("CSV saved: %s", opt.CSVPath)
		}
	}
	if opt.JSONPath != "" {
		if err := writeJSON(opt.JSONPath, results); err != nil {
			uiErr.Warn("Cannot write JSON: %v", err)
		} else {
			uiErr.OK("JSON saved: %s", opt.JSONPath)
		}
	}

	uiOut := newUI(os.Stdout)
	uiOut.Section("Best SNI candidates")
	printTable(results, opt, uiOut)

	printSummary(results, uiErr)
	uiErr.Info("Use only a target from the same subnet. A remote target can look suspicious.")
}

func targetLabel(opt Options) string {
	if opt.Target == "" {
		return "auto-detect"
	}
	return opt.Target
}

func topLabel(top int) string {
	if top == 0 {
		return "all"
	}
	return strconv.Itoa(top)
}

func parseOptions() (Options, error) {
	var opt Options
	var timeoutMs int

	flag.StringVar(&opt.Target, "target", "", "target IPv4 address or CIDR subnet; empty means auto-detect")
	flag.IntVar(&opt.Expand, "expand", 0, "number of adjacent /24 subnets to scan in both directions")
	flag.IntVar(&opt.Threads, "thread", 16, "number of concurrent workers (1-512)")
	flag.IntVar(&timeoutMs, "timeout", 3000, "network timeout in milliseconds")
	flag.IntVar(&opt.Top, "top", 50, "number of rows in the final table; 0 means all")
	flag.IntVar(&opt.Port, "port", 443, "target TCP port")
	flag.BoolVar(&opt.All, "all", false, "include FOREIGN_REALITY, SUBNET_PROXY, HRR_UNSUPPORTED, SELF_SIGNED, and ERROR_PAGE entries")
	flag.StringVar(&opt.CSVPath, "csv", "", "write full results to a CSV file")
	flag.StringVar(&opt.JSONPath, "json", "", "write full results to a JSON file")

	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintln(out, "reality-scanner - SNI scanner for VLESS XHTTP REALITY")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Usage:")
		fmt.Fprintln(out, "  reality-scanner [flags]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Examples:")
		fmt.Fprintln(out, "  reality-scanner --thread 32 --expand 1 --top 50")
		fmt.Fprintln(out, "  reality-scanner --target 89.110.94.0/24 --thread 16 --csv results.csv")
		fmt.Fprintln(out, "  reality-scanner --target 89.110.94.83 --all")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Flags:")
		flag.PrintDefaults()
	}

	flag.Parse()
	if flag.NArg() != 0 {
		return opt, fmt.Errorf("unexpected arguments: %v", flag.Args())
	}
	if opt.Threads < 1 || opt.Threads > 512 {
		return opt, errors.New("--thread must be in the range 1..512")
	}
	if timeoutMs <= 0 {
		return opt, errors.New("--timeout must be greater than 0")
	}
	if opt.Port < 1 || opt.Port > 65535 {
		return opt, errors.New("--port must be in the range 1..65535")
	}
	if opt.Expand < 0 {
		return opt, errors.New("--expand must be 0 or greater")
	}
	if opt.Top < 0 {
		return opt, errors.New("--top must be 0 or greater")
	}
	opt.Timeout = time.Duration(timeoutMs) * time.Millisecond
	return opt, nil
}
