package web

import (
	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
)

// newPasswordProblem checks a new password as every form does ("" = fine):
// its length (auth.PasswordProblem).
func newPasswordProblem(pw string) string {
	if p := auth.PasswordProblem(pw); p != "" {
		return "Password: " + p
	}
	return ""
}

// passwordProblem checks a new password typed twice ("" = fine).
func passwordProblem(pw, repeat string) string {
	switch {
	case newPasswordProblem(pw) != "":
		return newPasswordProblem(pw)
	case pw != repeat:
		return "Passwords differ"
	}
	return ""
}

// emailProblem checks an optional email address ("" = fine).
func emailProblem(email string) string {
	if email == "" || config.ValidEmail(email) {
		return ""
	}
	return "Email: not an address"
}
