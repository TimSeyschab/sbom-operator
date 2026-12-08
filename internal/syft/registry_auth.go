package syft

import (
	"strings"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

// anonymousRegistryCredentials returns an explicit anonymous authenticator for
// allowlisted registry authorities. An explicit authenticator is required to
// prevent Stereoscope from falling back to the default Docker keychain.
// A nil result preserves the existing credential resolution path.
// imageID must be the effective image reference, after proxy rewriting.
func anonymousRegistryCredentials(imageID string, registries []string) []image.RegistryCredentials {
	if len(registries) == 0 {
		return nil
	}
	ref, err := name.ParseReference(imageID)
	if err != nil {
		return nil
	}
	registry := ref.Context().RegistryStr()
	for _, allowed := range registries {
		if strings.TrimSpace(allowed) == registry {
			return []image.RegistryCredentials{{Authority: registry, Authenticator: authn.Anonymous}}
		}
	}
	return nil
}
