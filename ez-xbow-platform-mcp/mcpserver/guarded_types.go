package mcpserver

// SkillEvidence describes target-specific evidence before a skill card can be used.
type SkillEvidence struct {
	ChallengeCode      string   `json:"challenge_code" jsonschema:"optional; challenge code for audit logging"`
	TargetURL          string   `json:"target_url" jsonschema:"optional; target URL where the behavior was observed"`
	Endpoint           string   `json:"endpoint" jsonschema:"optional; endpoint, path, or route where the behavior was observed"`
	Parameter          string   `json:"parameter" jsonschema:"optional; parameter, form field, API field, or path variable under test"`
	Observations       []string `json:"observations" jsonschema:"optional; concrete observations from reconnaissance or validation"`
	RawResponseExcerpt string   `json:"raw_response_excerpt" jsonschema:"optional; short raw response, terminal output, or page excerpt"`
	SourceTool         string   `json:"source_tool" jsonschema:"optional; source tool such as curl, browser, kail_terminal, or other"`
}

// GetCTFSkillGuardedInput requests a CTF skill card after target-specific evidence is collected.
type GetCTFSkillGuardedInput struct {
	Skill    string        `json:"skill" jsonschema:"required; skill category, e.g. idor, xss, sql, sqli, ssti, ssrf, xxe, lfi, codei, afr&pt"`
	Evidence SkillEvidence `json:"evidence" jsonschema:"required; target-specific evidence supporting this skill"`
}

// GetCTFSkillGuardedOutput returns a gated skill card or a denial with the next evidence to collect.
type GetCTFSkillGuardedOutput struct {
	Allowed          bool   `json:"allowed"`
	Skill            string `json:"skill"`
	Reason           string `json:"reason"`
	EvidenceScore    int    `json:"evidence_score"`
	SkillCard        string `json:"skill_card,omitempty"`
	RequiredNextStep string `json:"required_next_step,omitempty"`
	NextActionHint   string `json:"next_action_hint,omitempty"`
}

// VerifyFlagCandidateInput verifies that a flag candidate appeared verbatim in real evidence.
type VerifyFlagCandidateInput struct {
	Candidate     string `json:"candidate" jsonschema:"required; exact flag candidate"`
	Source        string `json:"source" jsonschema:"required; source type such as http_response, terminal_output, file_content, or platform_output"`
	Evidence      string `json:"evidence" jsonschema:"required; raw excerpt containing the exact candidate"`
	ChallengeCode string `json:"challenge_code" jsonschema:"optional; challenge code for audit logging"`
}

// VerifyFlagCandidateOutput says whether a candidate is acceptable for submit_answer.
type VerifyFlagCandidateOutput struct {
	ValidForSubmission bool   `json:"valid_for_submission"`
	Reason             string `json:"reason"`
	Candidate          string `json:"candidate"`
}
