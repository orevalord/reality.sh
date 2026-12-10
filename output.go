package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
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
			case CategoryForeignReality,
				CategorySubnetProxy,
				CategoryHRRUnsupported,
				CategorySelfSigned,
				CategoryErrorPage:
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

func printTable(results []Result, opt Options, ui *UI) {
	rows := visibleResults(results, opt.All, opt.Top)
	if len(rows) == 0 {
		fmt.Fprintln(ui.out, "No candidates found.")
		return
	}

	headers := []string{
		"#", "IP", "SNI (Domain)", "SCORE", "CATEGORY",
		"HTTP", "RTT", "SIZE", "IPV6", "SIGNALS", "ISSUER",
	}
	widths := tableWidths(rows, headers)

	headerCells := make([]string, len(headers))
	ruleCells := make([]string, len(headers))
	for i, header := range headers {
		headerCells[i] = ui.colorize(padRight(header, widths[i]), ansiBold)
		ruleCells[i] = ui.colorize(strings.Repeat(ui.sym.rule, widths[i]), ansiDim)
	}
	fmt.Fprintln(ui.out, strings.Join(headerCells, "  "))
	fmt.Fprintln(ui.out, strings.Join(ruleCells, "  "))

	for i, r := range rows {
		ipv6 := "NO"
		if r.HasIPv6 {
			ipv6 = "YES"
		}
		signals := r.Signals
		if signals == "" {
			signals = "-"
		}
		issuer := r.Issuer
		if issuer == "" {
			issuer = "-"
		}

		cells := []string{
			ui.colorize(padRight(strconv.Itoa(i+1), widths[0]), ansiDim),
			padRight(r.IP, widths[1]),
			ui.colorize(padRight(truncate(r.Domain, widths[2], ui.ellipsis()), widths[2]), ansiBold),
			ui.colorize(padRight(strconv.Itoa(r.Score), widths[3]), scoreColor(r.Score)),
			ui.colorize(padRight(r.Category, widths[4]), categoryColor(r.Category)),
			ui.colorize(padRight(strconv.Itoa(r.HTTPStatus), widths[5]), httpColor(r.HTTPStatus)),
			padRight(strconv.FormatInt(r.RTTMs, 10)+"ms", widths[6]),
			padRight(formatSize(r.BodyBytes), widths[7]),
			ui.colorize(padRight(ipv6, widths[8]), ipv6Color(r.HasIPv6)),
			ui.colorize(padRight(signals, widths[9]), signalColor(r.Signals)),
			padRight(truncate(issuer, widths[10], ui.ellipsis()), widths[10]),
		}
		fmt.Fprintln(ui.out, strings.Join(cells, "  "))
	}
}

func tableWidths(rows []Result, headers []string) []int {
	widths := make([]int, len(headers))
	for i, header := range headers {
		widths[i] = utf8.RuneCountInString(header)
	}

	widths[0] = max(widths[0], 3)
	widths[1] = max(widths[1], 15)
	widths[2] = max(widths[2], 12)
	widths[3] = max(widths[3], 5)
	widths[4] = max(widths[4], 15)
	widths[5] = max(widths[5], 4)
	widths[6] = max(widths[6], 6)
	widths[7] = max(widths[7], 5)
	widths[8] = max(widths[8], 4)
	widths[9] = max(widths[9], 7)
	widths[10] = max(widths[10], 6)

	for _, r := range rows {
		widths[0] = max(widths[0], len(strconv.Itoa(len(rows))))
		widths[1] = max(widths[1], len(r.IP))
		widths[2] = max(widths[2], min(utf8.RuneCountInString(r.Domain), 22))
		widths[3] = max(widths[3], len(strconv.Itoa(r.Score)))
		widths[4] = max(widths[4], len(r.Category))
		widths[5] = max(widths[5], len(strconv.Itoa(r.HTTPStatus)))
		widths[6] = max(widths[6], len(strconv.FormatInt(r.RTTMs, 10)+"ms"))
		widths[7] = max(widths[7], len(formatSize(r.BodyBytes)))
		widths[8] = max(widths[8], len("NO"))
		widths[9] = max(widths[9], len(r.Signals))
		widths[10] = max(widths[10], min(utf8.RuneCountInString(r.Issuer), 24))
	}

	widths[2] = min(widths[2], 22)
	widths[10] = min(widths[10], 24)
	return widths
}

func padRight(text string, width int) string {
	pad := width - utf8.RuneCountInString(text)
	if pad <= 0 {
		return text
	}
	return text + strings.Repeat(" ", pad)
}

func truncate(text string, width int, ellipsis string) string {
	if utf8.RuneCountInString(text) <= width {
		return text
	}
	ellipsisWidth := utf8.RuneCountInString(ellipsis)
	if width <= ellipsisWidth {
		return string([]rune(ellipsis)[:width])
	}
	return string([]rune(text)[:width-ellipsisWidth]) + ellipsis
}

func scoreColor(score int) string {
	switch {
	case score >= 85:
		return ansiGreen + ansiBold
	case score >= 65:
		return ansiYellow
	default:
		return ansiRed
	}
}

func categoryColor(category string) string {
	switch category {
	case CategoryLiveSite:
		return ansiGreen + ansiBold
	case CategorySuspectStub:
		return ansiYellow
	case CategoryStubPage, CategoryRedirect:
		return ansiYellow
	case CategoryHRRUnsupported:
		return ansiMagenta
	case CategorySelfSigned, CategorySubnetProxy, CategoryErrorPage, CategoryForeignReality:
		return ansiRed
	default:
		return ""
	}
}

func httpColor(status int) string {
	switch {
	case status == 200:
		return ansiGreen
	case status >= 300 && status <= 399:
		return ansiYellow
	case status >= 400:
		return ansiRed
	default:
		return ansiDim
	}
}

func ipv6Color(hasIPv6 bool) string {
	if hasIPv6 {
		return ansiYellow
	}
	return ansiDim
}

func signalColor(signals string) string {
	if signals == "" {
		return ansiDim
	}
	return ansiGreen
}

func formatSize(n int) string {
	if n <= 0 {
		return "0KB"
	}
	return fmt.Sprintf("%dKB", (n+1023)/1024)
}

func printSummary(results []Result, ui *UI) {
	counts := make(map[string]int)
	for _, r := range results {
		counts[r.Category]++
	}
	order := []string{
		CategoryLiveSite, CategorySuspectStub, CategoryStubPage, CategoryRedirect,
		CategoryErrorPage, CategorySelfSigned, CategorySubnetProxy,
		CategoryHRRUnsupported, CategoryForeignReality,
	}
	var parts []string
	for _, category := range order {
		if counts[category] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", category, counts[category]))
		}
	}
	if len(parts) > 0 {
		ui.Info("Summary: %s", strings.Join(parts, ", "))
	}
}

func writeCSV(path string, results []Result) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	w := csv.NewWriter(file)
	if err := w.Write([]string{
		"ip", "domain", "score", "category", "dns_match", "hrr_detected",
		"has_ipv6", "http_status", "rtt_ms", "body_bytes", "signals",
		"title", "issuer", "redirect_location",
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
			strconv.FormatBool(r.HRRDetected),
			strconv.FormatBool(r.HasIPv6),
			strconv.Itoa(r.HTTPStatus),
			strconv.FormatInt(r.RTTMs, 10),
			strconv.Itoa(r.BodyBytes),
			r.Signals,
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
