// Package appleassets holds the build recipes --runtime apple stages for the
// Apple `container` CLI.
package appleassets

import _ "embed"

// ToolboxContainerfile builds the guest toolbox image: the host tools the
// native runtime calls, self-contained under /opt/leash.
//
//go:embed toolbox.Containerfile
var ToolboxContainerfile string
