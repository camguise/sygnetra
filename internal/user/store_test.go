package user

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/camguise/sygnetra/internal/storage"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	return NewStore(root)
}

func TestEmailUniquenessIsCaseInsensitiveAndConcurrent(t *testing.T) {
	s := testStore(t)
	if _, err := s.Create("Admin@Example.com", Administrator); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("admin@example.COM", Operator); err == nil {
		t.Fatal("accepted duplicate email with different case")
	}
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := NewStore(s.root).Create("race@example.com", ReadOnly)
			results <- err == nil
		}()
	}
	wg.Wait()
	close(results)
	created := 0
	for ok := range results {
		if ok {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("concurrent creates succeeded=%d, want 1", created)
	}
}

func TestBootstrapIsIdempotentAndDoesNotReplaceAdministrator(t *testing.T) {
	s := testStore(t)
	if _, created, err := s.Bootstrap(""); err != nil || created {
		t.Fatalf("empty bootstrap=(created %v, err %v)", created, err)
	}
	first, created, err := s.Bootstrap("Admin@Example.com")
	if err != nil || !created || first.Role != Administrator || first.IdentityBound() {
		t.Fatalf("bootstrap=(%+v, %v, %v)", first, created, err)
	}
	second, created, err := s.Bootstrap("changed@example.com")
	if err != nil || created || second.ID != first.ID || second.Email != first.Email {
		t.Fatalf("repeat bootstrap=(%+v, %v, %v)", second, created, err)
	}
	if _, _, err := s.Bootstrap("not-an-email"); err == nil {
		t.Fatal("accepted invalid configured email")
	}
	additional, err := s.Create("second@example.com", Administrator)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(first.ID, additional.ID); err != nil {
		t.Fatal(err)
	}
	retained, created, err := s.Bootstrap("Admin@Example.com")
	if err != nil || created || !retained.Deleted {
		t.Fatalf("deleted bootstrap was recreated: (%+v, %v, %v)", retained, created, err)
	}
}

func TestAuthenticateBindsVerifiedIdentityAndUsesIdentityAfterEmailChange(t *testing.T) {
	s := testStore(t)
	record, err := s.Create("first@example.com", Operator)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := s.Authenticate("https://issuer.example", "subject-1", "first@example.com")
	if err != nil || bound.ID != record.ID || !bound.IdentityBound() {
		t.Fatalf("first binding = %+v, %v", bound, err)
	}
	// A later login resolves the permanent identity; the email is only used
	// during first binding and may have changed at the identity provider.
	bound, err = s.Authenticate("https://issuer.example", "subject-1", "changed@example.com")
	if err != nil || bound.ID != record.ID {
		t.Fatalf("subsequent identity login = %+v, %v", bound, err)
	}
}

func TestAuthenticateFailsClosedForConflictsAndDisabledUsers(t *testing.T) {
	s := testStore(t)
	first, err := s.Create("first@example.com", Operator)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Create("second@example.com", ReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("issuer", "sub", "first@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("issuer", "sub", "second@example.com"); err != nil {
		t.Fatal("bound identity must not be redirected by changed email:", err)
	}
	if _, err := s.Authenticate("other-issuer", "sub", "first@example.com"); err == nil {
		t.Fatal("already-bound account accepted another identity")
	}
	if _, err := s.Update(second.ID, second.Email, second.Role, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("issuer", "new-sub", "second@example.com"); err == nil {
		t.Fatal("disabled account accepted first binding")
	}
	if first.ID == second.ID {
		t.Fatal("test setup produced duplicate IDs")
	}
}

func TestLastEnabledAdministratorProtection(t *testing.T) {
	s := testStore(t)
	admin, err := s.Create("admin@example.com", Administrator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(admin.ID, admin.Email, Administrator, false, "other"); err == nil {
		t.Fatal("disabled last enabled administrator")
	}
	if err := s.Delete(admin.ID, "other"); err == nil {
		t.Fatal("deleted last enabled administrator")
	}
	if _, err := s.Update(admin.ID, admin.Email, Operator, true, admin.ID); err == nil {
		t.Fatal("allowed self role change")
	}
	if err := s.Delete(admin.ID, admin.ID); err == nil {
		t.Fatal("allowed self deletion")
	}
	other, err := s.Create("other@example.com", Administrator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(admin.ID, admin.Email, Operator, false, "other"); err != nil {
		t.Fatalf("could not demote admin while another remains: %v", err)
	}
	if err := s.Delete(other.ID, "admin"); err == nil {
		t.Fatal("deleted the remaining enabled administrator")
	}
}

func TestBoundUserDeletionRetainsIdentityAndEmail(t *testing.T) {
	s := testStore(t)
	record, err := s.Create("bound@example.com", Operator)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.path(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	record.Issuer, record.Subject = "https://issuer.example", "stable-subject"
	if err := storage.WriteJSON(path, record); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(record.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	retained, err := s.Get(record.ID)
	if err != nil || !retained.Deleted || retained.Enabled || retained.Issuer != record.Issuer || retained.Subject != record.Subject {
		t.Fatalf("retained=(%+v, %v)", retained, err)
	}
	if _, err := s.Create("BOUND@example.com", ReadOnly); err == nil {
		t.Fatal("reused retained identity email")
	}
	if _, err := s.Update(record.ID, record.Email, record.Role, true, "admin"); err == nil {
		t.Fatal("re-enabled retained deleted record")
	}
}
