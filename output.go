package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"text/tabwriter"
)

func sortResults(results []Result) {
	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		if results[i].RTTMs != results[j].RTTMs {
			return results[i].RTTMs < results[j].RTTMs
		}
		if results[i].Domain != results[j].Domain {
			return results[i].Domain < results[j].Domain
		}
		return results[i].IP < results[j].IP
	})
}

func visibleResults(results []Result, all bool, top int) []Result {
	out := make([]Result, 0, len(results))
	for _, r := range results {
		if !all {
			switch r.Category {
			case CategoryForeignReality, CategorySelfSigned, CategoryErrorPage:
				continue
			}
		}
		out = append(out, r)
	}
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out
}

func printTable(results []Result, opt Options) {
	rows := visibleResults(results, opt.All, opt.Top)
	if len(rows) == 0 {
		fmt.Println("No candidates found.")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "#\tIP\tSNI (Domain)\tSCORE\tCATEGORY\tDNS\tHTTP\tRTT\tSIZE\tISSUER")
	fmt.Fprintln(w, "---\t-----------------\t------------------------\t-----\t------------\t------\t----\t------\t------\t---------------")

	for i, r := range rows {
		issuer := r.Issuer
		if issuer == "" {
			issuer = "-"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\t%s\t%d\t%dms\t%s\t%s\n",
			i+1,
			r.IP,
			r.Domain,
			r.Score,
			r.Category,
			r.DNSMatch,
			r.HTTPStatus,
			r.RTTMs,
			formatSize(r.BodyBytes),
			issuer,
		)
	}
	w.Flush()
}

func formatSize(n int) string {
	if n <= 0 {
		return "0KB"
	}
	return fmt.Sprintf("%dKB", (n+1023)/1024)
}

func writeCSV(path string, results []Result) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	w := csv.NewWriter(file)
	if err := w.Write([]string{
		"ip", "domain", "score", "category", "dns_match", "http_status",
		"rtt_ms", "body_bytes", "title", "issuer", "redirect_location",
	}); err != nil {
		return err
	}

	for _, r := range results {
		record := []string{
			r.IP,
			r.Domain,
			strconv.Itoa(r.Score),
			r.Category,
			r.DNSMatch,
			strconv.Itoa(r.HTTPStatus),
			strconv.FormatInt(r.RTTMs, 10),
			strconv.Itoa(r.BodyBytes),
			r.Title,
			r.Issuer,
			r.RedirectLocation,
		}
		if err := w.Write(record); err != nil {
			return err
		}
	}

	w.Flush()
	return w.Error()
}

func writeJSON(path string, results []Result) error {
	if results == nil {
		results = []Result{}
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0644)
}
