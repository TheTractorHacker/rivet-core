package store

// The Windows restricted execution context (EXEC-B1-2, Windows-unverified) keeps the password of its local account RivetRestricted in the
// state directory, protected exactly like the device token: DPAPI with machine scope inside the SYSTEM/Administrators-only directory (a 0600
// file on Linux, where the context needs no password). Nothing else ever reads it.

// RestrictedSecretPath is the file of the restricted account's password.
func (s *Store) RestrictedSecretPath() string { return s.path("restricted.secret") }

// SaveRestrictedSecret stores the restricted account's password protected at rest.
func (s *Store) SaveRestrictedSecret(v string) error {
	return s.writeSecret(s.RestrictedSecretPath(), v)
}

// LoadRestrictedSecret reads it back ("" when there is none).
func (s *Store) LoadRestrictedSecret() (string, error) { return s.readSecret(s.RestrictedSecretPath()) }
