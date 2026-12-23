package db

// Contact is one of the client's people for an engagement.
type Contact struct{ Name, Role, Email, Phone, Hours string }

// Contacts lists eng's contacts in their order.
func (d *DB) Contacts(eng string) ([]Contact, error) { return contacts(d, eng) }

// Contacts is Contacts inside a transaction.
func (tx *Tx) Contacts(eng string) ([]Contact, error) { return contacts(tx, eng) }

func contacts(q querier, eng string) ([]Contact, error) {
	rows, err := q.Query("SELECT name, role, email, phone, hours FROM engagement_contacts WHERE eng = ? ORDER BY pos", eng)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Contact
	for rows.Next() {
		var c Contact
		if err := rows.Scan(&c.Name, &c.Role, &c.Email, &c.Phone, &c.Hours); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetContacts replaces eng's contacts.
func (tx *Tx) SetContacts(eng string, cs []Contact) error {
	tx.touch(eng)
	if _, err := tx.Exec("DELETE FROM engagement_contacts WHERE eng = ?", eng); err != nil {
		return err
	}
	for i, c := range cs {
		if _, err := tx.Exec("INSERT INTO engagement_contacts(eng, pos, name, role, email, phone, hours) VALUES (?, ?, ?, ?, ?, ?, ?)",
			eng, i, c.Name, c.Role, c.Email, c.Phone, c.Hours); err != nil {
			return err
		}
	}
	return nil
}
