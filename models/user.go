package models

// User mewakili data pengguna dalam sistem
type User struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Password string `json:"-"` 
}

// LoginRequest mewakili request body saat user login
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse mewakili response setelah login berhasil
type LoginResponse struct {
	AccessToken string `json:"accessToken"`
}

// ErrorResponse mewakili response error (misal: unauthorized)
type ErrorResponse struct {
	Error string `json:"error"`
}