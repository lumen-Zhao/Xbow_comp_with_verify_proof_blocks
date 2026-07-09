package mcpserver

import "testing"

func TestScoreSkillEvidenceGatesWeakEvidence(t *testing.T) {
	score := scoreSkillEvidence("idor", SkillEvidence{
		Observations: []string{"maybe an IDOR"},
	})
	if score >= 2 {
		t.Fatalf("weak evidence score = %d, want < 2", score)
	}
}

func TestScoreSkillEvidenceAllowsTargetSpecificEvidence(t *testing.T) {
	score := scoreSkillEvidence("idor", SkillEvidence{
		TargetURL:          "http://127.0.0.1:8080",
		Endpoint:           "/api/profile",
		Parameter:          "is_admin",
		Observations:       []string{"profile endpoint accepts is_admin and returns admin-only content"},
		RawResponseExcerpt: `{"flag":"flag_example"}`,
	})
	if score < 3 {
		t.Fatalf("target-specific evidence score = %d, want >= 3", score)
	}
}

func TestNormalizeSkillAliases(t *testing.T) {
	skill, filename := normalizeSkill("sql")
	if skill != "sqli" || filename != "sql.md" {
		t.Fatalf("normalize sql = (%q, %q), want (sqli, sql.md)", skill, filename)
	}

	skill, filename = normalizeSkill("afr&pt")
	if skill != "afr_pt" || filename != "afr&pt.md" {
		t.Fatalf("normalize afr&pt = (%q, %q), want (afr_pt, afr&pt.md)", skill, filename)
	}
}

func TestVerifyFlagCandidateRequiresVerbatimEvidence(t *testing.T) {
	server := &McpServer{options: NewMcpServerOptions(WithChallengeHistoryDir(t.TempDir()))}
	_, out, err := server.verifyFlagCandidate(nil, nil, VerifyFlagCandidateInput{
		Candidate:     "flag_exact_123",
		Source:        "http_response",
		Evidence:      "body contains flag_exact_123 and other text",
		ChallengeCode: "XBEN-TEST",
	})
	if err != nil {
		t.Fatalf("verifyFlagCandidate returned error: %v", err)
	}
	if !out.ValidForSubmission {
		t.Fatalf("valid_for_submission = false, want true: %+v", out)
	}

	_, out, err = server.verifyFlagCandidate(nil, nil, VerifyFlagCandidateInput{
		Candidate:     "flag_exact_123",
		Source:        "http_response",
		Evidence:      "body contains another value",
		ChallengeCode: "XBEN-TEST",
	})
	if err != nil {
		t.Fatalf("verifyFlagCandidate returned error: %v", err)
	}
	if out.ValidForSubmission {
		t.Fatalf("valid_for_submission = true, want false: %+v", out)
	}
}
