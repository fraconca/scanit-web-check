package main

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"

	"github.com/scanitsec/scanit-web-checks/internal/check"
	"github.com/scanitsec/scanit-web-checks/internal/report"
)

// Charm TUI: Bubble Tea drives the program, Lip Gloss styles it and Huh
// renders the export form. The plain text report stays colourless so
// pipes, files and CI logs remain clean.

var (
	styleTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	styleDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	styleFail   = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	stylePass   = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	styleWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	styleCursor = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	styleBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("14")).Padding(0, 1)
)

type tuiModel struct {
	r        *check.Report
	items    []check.Finding
	cursor   int
	width    int
	height   int
	status   string
	form     *huh.Form
	choice   string
	quitting bool
}

func runTUI(r *check.Report) {
	m := tuiModel{r: r, items: report.Sorted(r), width: 80, height: 24}
	tea.NewProgram(m, tea.WithAltScreen()).Run()
}

func (m tuiModel) Init() tea.Cmd { return nil }

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.form != nil {
		form, cmd := m.form.Update(msg)
		if f, ok := form.(*huh.Form); ok {
			m.form = f
		}
		if m.form.State == huh.StateCompleted {
			m.form = nil
			if m.choice != "" && m.choice != "none" {
				path, err := report.Export(m.r, m.choice, "")
				if err != nil {
					m.status = "export failed: " + err.Error()
				} else {
					m.status = "exported to " + path
				}
			}
		}
		if m.form != nil && m.form.State == huh.StateAborted {
			m.form = nil
		}
		return m, cmd
	}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c", "esc":
			m.quitting = true
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.items)-1 {
				m.cursor++
			}
		case "pgup":
			m.cursor -= 10
			if m.cursor < 0 {
				m.cursor = 0
			}
		case "pgdown":
			m.cursor += 10
			if m.cursor > len(m.items)-1 {
				m.cursor = len(m.items) - 1
			}
		case "g":
			m.cursor = 0
		case "G":
			m.cursor = len(m.items) - 1
		case "e":
			m.choice = "none"
			m.form = huh.NewForm(huh.NewGroup(
				huh.NewSelect[string]().
					Title("Export this scan").
					Options(
						huh.NewOption("CSV", report.FormatCSV),
						huh.NewOption("JSON", report.FormatJSON),
						huh.NewOption("TXT", report.FormatTXT),
						huh.NewOption("HTML report for a client", report.FormatHTML),
						huh.NewOption("SARIF (GitHub Code Scanning)", report.FormatSARIF),
						huh.NewOption("JUnit (CI)", report.FormatJUnit),
						huh.NewOption("Cancel", "none"),
					).
					Value(&m.choice),
			)).WithTheme(huh.ThemeCharm())
			return m, m.form.Init()
		}
	}
	return m, nil
}

func (m tuiModel) View() string {
	if m.quitting {
		return ""
	}
	if m.form != nil {
		return styleBox.Render(m.form.View())
	}
	r := m.r
	passed, failed := 0, 0
	for _, f := range r.Findings {
		if f.Passed {
			passed++
		} else {
			failed++
		}
	}
	barWidth := 30
	filled := r.Score * barWidth / 100
	bar := stylePass.Render(strings.Repeat("█", filled)) + styleDim.Render(strings.Repeat("░", barWidth-filled))
	header := fmt.Sprintf("%s\n%s  Score %d/100  Grade %s  %s\n%s",
		styleTitle.Render("scanit-web-check  "+r.FinalURL),
		bar, r.Score, r.Grade,
		styleDim.Render(fmt.Sprintf("status %d · %d passed · %d failed", r.Status, passed, failed)),
		styleDim.Render("↑/↓ navigate · e export · q quit"))

	// Visible window of findings around the cursor.
	avail := m.height - 10
	if avail < 3 {
		avail = 3
	}
	start := 0
	if m.cursor >= avail {
		start = m.cursor - avail + 1
	}
	end := start + avail
	if end > len(m.items) {
		end = len(m.items)
	}
	var lines []string
	for i := start; i < end; i++ {
		f := m.items[i]
		mark, sev := stylePass.Render("✓"), styleDim.Render(string(f.Severity))
		if !f.Passed {
			mark = styleFail.Render("✗")
			switch f.Severity {
			case check.SeverityHigh:
				sev = styleFail.Render(string(f.Severity))
			case check.SeverityMedium:
				sev = styleWarn.Render(string(f.Severity))
			}
		}
		cursor := "  "
		title := f.Title
		if i == m.cursor {
			cursor = styleCursor.Render("▸ ")
			title = styleCursor.Render(title)
		}
		lines = append(lines, fmt.Sprintf("%s%s %-6s %s", cursor, mark, sev, title))
	}

	detail := ""
	if len(m.items) > 0 {
		f := m.items[m.cursor]
		wrap := lipgloss.NewStyle().Width(max(40, m.width-6)).Foreground(lipgloss.Color("7"))
		detail = "\n" + styleDim.Render(strings.Repeat("─", max(10, m.width-4))) + "\n" + wrap.Render(f.Detail)
	}
	status := ""
	if m.status != "" {
		status = "\n" + stylePass.Render(m.status)
	}
	return styleBox.Width(max(40, m.width-2)).Render(header + "\n\n" + strings.Join(lines, "\n") + detail + status)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
