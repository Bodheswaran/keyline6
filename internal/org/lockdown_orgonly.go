//go:build orgonly

package org

// IsOrgOnlyBuild reports whether this binary was compiled with -tags orgonly
// (hard-disabling Personal Mode, --lan-demo, custom relays, and external /pair).
const IsOrgOnlyBuild = true
