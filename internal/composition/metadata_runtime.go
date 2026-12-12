package composition

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	metadatamodel "github.com/domainry/domainry-identity/internal/domain/metadata/model"
	metadataservice "github.com/domainry/domainry-identity/internal/domain/metadata/service"
)

// MetadataRuntime is an in-process, read-optimized projection of the persisted
// metadata catalog. It is deliberately not the Plane Runtime engine.
type MetadataRuntime struct {
	mu                       sync.RWMutex
	snapshot                 metadatamodel.MetadataSchemaSnapshot
	projectObjectsByOwner    map[string][]definitionmodel.ObjectSchema
	projectRoles             []identitymodel.RoleSchema
	projectProfileExtensions []identitymodel.IdentityProfileExtension
}

func NewMetadataRuntime(state metadataservice.SchemaSnapshotState) *MetadataRuntime {
	return &MetadataRuntime{
		snapshot:              metadataservice.BuildSchemaSnapshot(state),
		projectObjectsByOwner: map[string][]definitionmodel.ObjectSchema{},
	}
}

func (r *MetadataRuntime) ActivateMetadata(snapshot metadatamodel.MetadataSchemaSnapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snapshot = metadataservice.BuildSchemaSnapshot(snapshotState(snapshot))
}

func (r *MetadataRuntime) Schema() metadatamodel.MetadataSchemaSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := r.snapshot
	result.IdentityProfileExtensions = effectiveProjectProfileExtensions(result.IdentityProfileExtensions, r.projectProfileExtensions)
	return result
}

func (r *MetadataRuntime) ReplaceProjectProfileExtensions(extensions []identitymodel.IdentityProfileExtension) {
	project := append([]identitymodel.IdentityProfileExtension(nil), extensions...)
	sort.Slice(project, func(left, right int) bool { return project[left].ObjectKey < project[right].ObjectKey })
	r.mu.Lock()
	defer r.mu.Unlock()
	r.projectProfileExtensions = project
}

func effectiveProjectProfileExtensions(source, project []identitymodel.IdentityProfileExtension) []identitymodel.IdentityProfileExtension {
	byObject := make(map[string]identitymodel.IdentityProfileExtension, len(source)+len(project))
	for _, extension := range source {
		if key := strings.TrimSpace(extension.ObjectKey); key != "" {
			byObject[key] = extension
		}
	}
	for _, extension := range project {
		if key := strings.TrimSpace(extension.ObjectKey); key != "" {
			byObject[key] = extension
		}
	}
	result := make([]identitymodel.IdentityProfileExtension, 0, len(byObject))
	for _, extension := range byObject {
		result = append(result, extension)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].ObjectKey < result[right].ObjectKey })
	return result
}

// ReplaceProjectObjectsForOwner refreshes one application's object directory
// used only by Identity's effective field-access projection. Keeping the
// directories source-owned prevents a later remote application publication
// from erasing objects published by applications that are already active.
func (r *MetadataRuntime) ReplaceProjectObjectsForOwner(sourceOwner string, objects []definitionmodel.ObjectSchema) error {
	sourceOwner = strings.TrimSpace(sourceOwner)
	if sourceOwner == "" {
		return fmt.Errorf("project object source owner is required")
	}
	projectObjects := append([]definitionmodel.ObjectSchema(nil), objects...)
	seen := make(map[string]bool, len(projectObjects))
	for index := range projectObjects {
		projectObjects[index].Key = strings.TrimSpace(projectObjects[index].Key)
		if projectObjects[index].Key == "" || seen[projectObjects[index].Key] {
			return fmt.Errorf("project object catalog %q contains an invalid or duplicate object key %q", sourceOwner, projectObjects[index].Key)
		}
		seen[projectObjects[index].Key] = true
	}
	sort.Slice(projectObjects, func(left, right int) bool { return projectObjects[left].Key < projectObjects[right].Key })
	r.mu.Lock()
	defer r.mu.Unlock()
	for owner, existing := range r.projectObjectsByOwner {
		if owner == sourceOwner {
			continue
		}
		for _, object := range existing {
			if seen[strings.TrimSpace(object.Key)] {
				return fmt.Errorf("project object %q is already owned by %q", object.Key, owner)
			}
		}
	}
	if len(projectObjects) == 0 {
		delete(r.projectObjectsByOwner, sourceOwner)
	} else {
		r.projectObjectsByOwner[sourceOwner] = projectObjects
	}
	return nil
}

// ProjectObjects returns the application-owned object catalog without mixing
// in Identity-owned metadata. Metadata candidate validation uses this to
// validate persisted project-role field policy overlays against the same
// schema used by effective access evaluation.
func (r *MetadataRuntime) ProjectObjects() []definitionmodel.ObjectSchema {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return projectObjectsByOwner(r.projectObjectsByOwner)
}

// ReplaceProjectRoles keeps the embedding application's role catalog separate
// from Identity-owned metadata. Metadata authoring reloads the source snapshot;
// the application overlay must therefore be reapplied instead of being lost.
func (r *MetadataRuntime) ReplaceProjectRoles(roles []identitymodel.RoleSchema) {
	projectRoles := append([]identitymodel.RoleSchema(nil), roles...)
	sort.Slice(projectRoles, func(left, right int) bool { return projectRoles[left].Key < projectRoles[right].Key })
	r.mu.Lock()
	defer r.mu.Unlock()
	r.projectRoles = projectRoles
}

// ProjectRoleDefinition returns only the application-owned role definition.
// It deliberately excludes Identity-authored roles and persisted overlays.
func (r *MetadataRuntime) ProjectRoleDefinition(key string) (identitymodel.RoleSchema, bool) {
	key = strings.TrimSpace(key)
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, role := range r.projectRoles {
		if strings.TrimSpace(role.Key) == key {
			return role, true
		}
	}
	return identitymodel.RoleSchema{}, false
}

// EffectiveRoleDefinitions composes Identity-owned definitions with the
// application-owned overlay. The application definition wins on a key
// collision, matching the project-role publication contract.
func (r *MetadataRuntime) EffectiveRoleDefinitions(source []identitymodel.RoleSchema) []identitymodel.RoleSchema {
	r.mu.RLock()
	projectRoles := append([]identitymodel.RoleSchema(nil), r.projectRoles...)
	r.mu.RUnlock()
	byKey := make(map[string]identitymodel.RoleSchema, len(source)+len(projectRoles))
	for _, role := range source {
		if key := strings.TrimSpace(role.Key); key != "" {
			role.Key = key
			byKey[key] = role
		}
	}
	for _, role := range projectRoles {
		if key := strings.TrimSpace(role.Key); key != "" {
			role.Key = key
			if override, found := byKey[key]; found && override.ProjectFieldPermissionOverride {
				role.FieldPermissions = append([]identitymodel.FieldPermission(nil), override.FieldPermissions...)
			}
			if override, found := byKey[key]; found && override.ProjectPermissionOverride {
				role.Permissions = append([]identitymodel.RolePermission(nil), override.Permissions...)
			}
			byKey[key] = role
		}
	}
	roles := make([]identitymodel.RoleSchema, 0, len(byKey))
	for _, role := range byKey {
		roles = append(roles, role)
	}
	sort.Slice(roles, func(left, right int) bool { return roles[left].Key < roles[right].Key })
	return roles
}

// EffectiveAccessObjects combines source-owned Identity objects with the
// embedding application's published objects. Identity-owned definitions win
// on a key collision, keeping module ownership fail-closed.
func (r *MetadataRuntime) EffectiveAccessObjects() []definitionmodel.ObjectSchema {
	r.mu.RLock()
	defer r.mu.RUnlock()
	objects := append([]definitionmodel.ObjectSchema(nil), r.snapshot.Objects...)
	projectObjects := projectObjectsByOwner(r.projectObjectsByOwner)
	seen := make(map[string]bool, len(objects)+len(projectObjects))
	for _, object := range objects {
		if key := strings.TrimSpace(object.Key); key != "" {
			seen[key] = true
		}
	}
	for _, object := range projectObjects {
		key := strings.TrimSpace(object.Key)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		objects = append(objects, object)
	}
	sort.Slice(objects, func(left, right int) bool { return objects[left].Key < objects[right].Key })
	return objects
}

func projectObjectsByOwner(source map[string][]definitionmodel.ObjectSchema) []definitionmodel.ObjectSchema {
	owners := make([]string, 0, len(source))
	for owner := range source {
		owners = append(owners, owner)
	}
	sort.Strings(owners)
	result := []definitionmodel.ObjectSchema{}
	for _, owner := range owners {
		result = append(result, source[owner]...)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].Key < result[right].Key })
	return result
}

func (r *MetadataRuntime) SchemaForPrincipal(_ context.Context, principal identitymodel.Principal) metadatamodel.MetadataSchemaSnapshot {
	return metadataservice.SnapshotForPrincipal(r.Schema(), principal)
}

func snapshotState(snapshot metadatamodel.MetadataSchemaSnapshot) metadataservice.SchemaSnapshotState {
	return metadataservice.SchemaSnapshotState{
		TemplateID: snapshot.TemplateID, TemplateVersion: snapshot.TemplateVersion, Name: snapshot.Name,
		Objects: snapshot.Objects, Actions: snapshot.Actions, Roles: snapshot.Roles,
		PermissionSets: snapshot.PermissionSets, PermissionSetGroups: snapshot.PermissionSetGroups,
		Guardrails: snapshot.Guardrails, IdentityProfileExtensions: snapshot.IdentityProfileExtensions,
	}
}
