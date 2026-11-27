package db

import (
	"encoding/json"
	"testing"
)

// SeedTool must not overwrite a description the user edited, but it must upgrade a
// row still carrying the pre-translation shipped text — otherwise an English build
// keeps serving Chinese tool descriptions out of the database forever, because the
// seed is first-insert-only.
func TestSeedToolUpgradesLegacyTextOnly(t *testing.T) {
	d, err := Open(testDSN(t)) // skips when no PG is configured
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	ctx := t.Context()

	schemaCN := `{"type":"object","properties":{"host":{"type":"string","description":"目标主机"}}}`
	schemaEN := `{"type":"object","properties":{"host":{"type":"string","description":"target host"}}}`

	cases := []struct {
		name      string
		key       string
		seedDesc  string
		seedSchem string
		wantDesc  string
		wantSchem string
	}{
		{
			name:      "legacy CJK row is upgraded",
			key:       "zz_seed_legacy",
			seedDesc:  "【隧道】部署反向隧道",
			seedSchem: schemaCN,
			wantDesc:  "Deploy a reverse tunnel",
			wantSchem: schemaEN,
		},
		{
			name:      "user-edited English row is preserved",
			key:       "zz_seed_edited",
			seedDesc:  "my own wording for this tool",
			seedSchem: schemaEN,
			wantDesc:  "my own wording for this tool",
			wantSchem: schemaEN,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := d.ExecContext(ctx, `DELETE FROM tools WHERE key=$1`, c.key); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ExecContext(ctx, `INSERT INTO tools(key,system,description,schema,agents,enabled) VALUES ($1,true,$2,$3,'[]',true)`,
				c.key, c.seedDesc, c.seedSchem); err != nil {
				t.Fatal(err)
			}
			// Re-seeding with the English code default is what every boot does.
			if err := d.SeedTool(c.key, "Deploy a reverse tunnel", json.RawMessage(schemaEN), json.RawMessage(`[]`)); err != nil {
				t.Fatal(err)
			}
			var desc, schema string
			if err := d.QueryRowContext(ctx, `SELECT description, schema::text FROM tools WHERE key=$1`, c.key).Scan(&desc, &schema); err != nil {
				t.Fatal(err)
			}
			if desc != c.wantDesc {
				t.Errorf("description = %q, want %q", desc, c.wantDesc)
			}
			var got, want any
			_ = json.Unmarshal([]byte(schema), &got)
			_ = json.Unmarshal([]byte(c.wantSchem), &want)
			if !jsonEqual(got, want) {
				t.Errorf("schema = %s, want %s", schema, c.wantSchem)
			}
			_, _ = d.ExecContext(ctx, `DELETE FROM tools WHERE key=$1`, c.key)
		})
	}
}

func jsonEqual(a, b any) bool {
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	return string(aj) == string(bj)
}
