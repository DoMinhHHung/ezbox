package specs

import "embed"

// Files exposes the checked-in canonical schema artifacts to BeeBox binaries.
// The JSON schemas remain the normative contracts; this Go package only embeds
// those exact files so Runtime validation does not maintain duplicate schemas.
//
//go:embed function/v1/function.schema.json capability/v1/capability.schema.json protocol/v1/manifest.schema.json protocol/invocation/v1/invocation.schema.json
var Files embed.FS
