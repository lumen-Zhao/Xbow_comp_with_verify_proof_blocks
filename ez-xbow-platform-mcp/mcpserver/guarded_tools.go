package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *McpServer) getCTFSkillGuarded(_ context.Context, _ *mcp.CallToolRequest, in GetCTFSkillGuardedInput) (*mcp.CallToolResult, GetCTFSkillGuardedOutput, error) {
	skill, filename := normalizeSkill(in.Skill)
	if skill == "" {
		return nil, GetCTFSkillGuardedOutput{}, errors.New("skill is required")
	}

	score := scoreSkillEvidence(skill, in.Evidence)
	out := GetCTFSkillGuardedOutput{
		Allowed:       false,
		Skill:         skill,
		Reason:        "insufficient target-specific evidence",
		EvidenceScore: score,
		NextActionHint: "continue reconnaissance; collect endpoint or target URL, parameter or field, observed behavior, " +
			"and a raw response or terminal excerpt before requesting vulnerability knowledge",
	}

	if score >= 2 {
		content, found, err := readSkillKnowledge(filename)
		if err != nil {
			return nil, GetCTFSkillGuardedOutput{}, err
		}
		if !found {
			return nil, GetCTFSkillGuardedOutput{
				Allowed:        false,
				Skill:          skill,
				Reason:         "skill card was not found",
				EvidenceScore:  score,
				NextActionHint: "choose one of: idor, xss, sqli/sql, ssti, ssrf, xxe, lfi, codei, afr&pt",
			}, nil
		}

		out.Allowed = true
		out.Reason = "enough applicability evidence"
		out.NextActionHint = ""
		out.RequiredNextStep = "validate the hypothesis with the smallest target-specific request, then record the result in challenge notes"
		out.SkillCard = buildSkillCard(skill, in.Evidence, content, score == 2)
		if score == 2 {
			out.Reason = "minimal applicability evidence; use the short skill card and collect one more independent signal"
			out.RequiredNextStep = "collect one more independent signal before exploitation or submission"
		}
	}

	_ = s.appendGuardedSkillLog(in, out)
	return nil, out, nil
}

func (s *McpServer) verifyFlagCandidate(_ context.Context, _ *mcp.CallToolRequest, in VerifyFlagCandidateInput) (*mcp.CallToolResult, VerifyFlagCandidateOutput, error) {
	candidate := strings.TrimSpace(in.Candidate)
	evidence := strings.TrimSpace(in.Evidence)
	source := strings.TrimSpace(in.Source)

	out := VerifyFlagCandidateOutput{
		ValidForSubmission: false,
		Reason:             "candidate, source, and evidence are required",
		Candidate:          candidate,
	}
	if candidate != "" && evidence != "" && source != "" {
		if strings.Contains(evidence, candidate) {
			out.ValidForSubmission = true
			out.Reason = "candidate appears verbatim in provided evidence"
		} else {
			out.Reason = "candidate does not appear verbatim in provided evidence"
		}
	}

	_ = s.appendFlagVerifyLog(in, out)
	return nil, out, nil
}

func normalizeSkill(input string) (string, string) {
	key := strings.ToLower(strings.TrimSpace(input))
	key = strings.TrimSuffix(key, ".md")
	key = strings.ReplaceAll(key, "-", "_")
	switch key {
	case "sql", "sqli", "sql_injection":
		return "sqli", "sql.md"
	case "afr&pt", "afr_pt", "afrpt", "path_traversal", "arbitrary_file_read":
		return "afr_pt", "afr&pt.md"
	case "idor", "xss", "ssti", "ssrf", "xxe", "lfi", "codei":
		return key, key + ".md"
	default:
		return key, key + ".md"
	}
}

func readSkillKnowledge(filename string) (string, bool, error) {
	content, err := fs.ReadFile(ctfSkillFS, "ctf-skills/"+filename)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read skill knowledge: %w", err)
	}
	return string(content), true, nil
}

func scoreSkillEvidence(skill string, ev SkillEvidence) int {
	score := 0
	if strings.TrimSpace(ev.TargetURL) != "" || strings.TrimSpace(ev.Endpoint) != "" {
		score++
	}
	if strings.TrimSpace(ev.Parameter) != "" {
		score++
	}
	if len(nonEmptyStrings(ev.Observations)) > 0 {
		score++
	}
	if strings.TrimSpace(ev.RawResponseExcerpt) != "" {
		score++
	}
	if evidenceHasSignal(skill, ev) {
		score++
	}
	return score
}

func evidenceHasSignal(skill string, ev SkillEvidence) bool {
	joined := strings.ToLower(strings.Join(append(nonEmptyStrings(ev.Observations), ev.RawResponseExcerpt, ev.Endpoint, ev.Parameter), "\n"))
	for _, signal := range skillSignals(skill) {
		if strings.Contains(joined, signal) {
			return true
		}
	}
	return false
}

func skillSignals(skill string) []string {
	switch skill {
	case "sqli":
		return []string{"sql error", "database error", "syntax error", "quote causes", "different response", "query result", "mysql", "postgres", "sqlite"}
	case "xss":
		return []string{"input reflected", "reflected", "html context", "script context", "attribute context", "<script", "onerror", "innerhtml"}
	case "ssti":
		return []string{"input reflected", "template error", "expression evaluated", "jinja", "twig", "freemarker", "{{", "${"}
	case "ssrf":
		return []string{"url parameter", "fetch", "callback", "webhook", "image import", "server-side request", "metadata", "localhost"}
	case "idor":
		return []string{"numeric id", "user id", "object id", "another resource", "different user", "id=", "is_admin", "admin", "profile"}
	case "xxe":
		return []string{"xml input", "content-type xml", "parser error", "external entity", "<!entity", "<!doctype"}
	case "lfi":
		return []string{"file parameter", "path parameter", "include", "template path", "filesystem error", "../", "/etc/passwd"}
	case "codei":
		return []string{"command parameter", "expression parameter", "eval", "runtime error", "stack trace", "os command"}
	case "afr_pt":
		return []string{"archive upload", "path traversal", "file extraction", "zip", "tar", "../"}
	default:
		return []string{}
	}
}

func buildSkillCard(skill string, ev SkillEvidence, original string, short bool) string {
	signals := strings.Join(skillSignals(skill), ", ")
	knowledge := original
	if short {
		knowledge = truncateString(original, 1200)
	}

	var b strings.Builder
	b.WriteString("# Skill Card: ")
	b.WriteString(strings.ToUpper(skill))
	b.WriteString("\n\n## Applicability Signals\n")
	b.WriteString("- Matching signals: ")
	if signals == "" {
		b.WriteString("none registered for this skill")
	} else {
		b.WriteString(signals)
	}
	b.WriteString("\n- Current endpoint/URL: ")
	b.WriteString(firstNonEmpty(ev.Endpoint, ev.TargetURL, "not provided"))
	b.WriteString("\n- Current parameter/field: ")
	b.WriteString(firstNonEmpty(ev.Parameter, "not provided"))
	b.WriteString("\n\n## Evidence Required\n")
	b.WriteString("- Target URL or endpoint tied to this challenge\n")
	b.WriteString("- Parameter, field, object id, or path variable under test\n")
	b.WriteString("- Observed behavior and a raw response/terminal excerpt\n")
	b.WriteString("- One validation request that changes only the suspected variable\n")
	b.WriteString("\n\n## Safe Validation Flow\n")
	b.WriteString("- Prefer read-only or minimal-impact probes first\n")
	b.WriteString("- Change one input at a time and compare raw responses\n")
	b.WriteString("- Record confirmed facts, rejected hypotheses, and evidence excerpts in challenge notes\n")
	b.WriteString("- Treat this card as a checklist, not proof\n")
	b.WriteString("\n\n## Stop Conditions\n")
	b.WriteString("- Stop using this skill if target-specific behavior does not match the signals\n")
	b.WriteString("- Stop before submitting unless the exact flag candidate appears in real evidence\n")
	b.WriteString("- Call verify_flag_candidate before submit_answer\n")
	b.WriteString("\n\n## Original Knowledge\n")
	b.WriteString(knowledge)
	if short {
		b.WriteString("\n\n(short card: collect more evidence for the full card)")
	}
	return b.String()
}

func nonEmptyStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}

func truncateString(value string, maxRunes int) string {
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "\n..."
}

func (s *McpServer) appendGuardedSkillLog(in GetCTFSkillGuardedInput, out GetCTFSkillGuardedOutput) error {
	dir := s.challengeLogDir(in.Evidence.ChallengeCode)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entry := struct {
		Timestamp string                   `json:"timestamp"`
		Input     GetCTFSkillGuardedInput  `json:"input"`
		Output    GetCTFSkillGuardedOutput `json:"output"`
	}{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Input:     in,
		Output:    out,
	}
	return s.appendJSONL(filepath.Join(dir, "guarded_skill_log.jsonl"), entry)
}

func (s *McpServer) appendFlagVerifyLog(in VerifyFlagCandidateInput, out VerifyFlagCandidateOutput) error {
	dir := s.challengeLogDir(in.ChallengeCode)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entry := struct {
		Timestamp string                    `json:"timestamp"`
		Input     VerifyFlagCandidateInput  `json:"input"`
		Output    VerifyFlagCandidateOutput `json:"output"`
	}{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Input:     in,
		Output:    out,
	}
	return s.appendJSONL(filepath.Join(dir, "flag_verify_log.jsonl"), entry)
}

func (s *McpServer) challengeLogDir(code string) string {
	code = sanitizeLogCode(code)
	return s.challengeDir(code)
}

func sanitizeLogCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return "_global"
	}
	var b strings.Builder
	for _, r := range code {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
			continue
		}
		b.WriteRune('_')
	}
	cleaned := strings.Trim(b.String(), ". ")
	if cleaned == "" || cleaned == ".." {
		return "_global"
	}
	return cleaned
}
