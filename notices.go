package main

import _ "embed"

// thirdPartyNotices holds the licences of everything compiled into the program. They
// ask to be passed on with every copy, so they travel inside it (easm-agent -licenses).
// TestThirdPartyNotices keeps the file in step with go.mod.
//
//go:embed THIRD_PARTY_NOTICES.txt
var thirdPartyNotices string
