// catalog/profiles.cue — only the PO edits this file
#Profile: {
	role:          string
	image:         string // a name adimd maps to the exact image it runs
	model:         string
	read:          [...("baseline" | "inputs")]
	write:         [...("workspace")]
	network:       ["proxy"]
	inputs_from?:  [...string]
	test_command?: [...string]
	ttl_minutes:   int & >0
	token_budget:  int & >0
}

profiles: coder: #Profile & {
	role:         "coder"
	image:        "adim/agent-go"
	model:        "claude-sonnet-5-5" | "claude-haiku-5-5"
	ttl_minutes:  <=120
	token_budget: <=500000
}

profiles: tester: #Profile & {
	role:         "tester"
	image:        "adim/agent-go"
	model:        "claude-haiku-5-5" | "claude-sonnet-5-5"
	write:        []
	test_command: ["go", "test", "./..."]
	ttl_minutes:  <=60
	token_budget: <=200000
}

// The PM plans, staffs and reviews an engagement but never writes work
// product. The broker generates its manifest from this profile, so every
// field is concrete; the PO approves it with `adim pm start`.
#PMProfile: {
	role:         "pm"
	image:        string
	model:        string
	read:         ["baseline", "sandboxes"]
	write:        []
	network:      ["proxy"]
	ttl_minutes:  int & >0
	token_budget: int & >0
}

profiles: pm: #PMProfile & {
	image:        "adim/agent-go"
	model:        "claude-opus-5-5"
	ttl_minutes:  240
	token_budget: 500000
}
