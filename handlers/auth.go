package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"assignment4/models"

	"golang.org/x/crypto/bcrypt"
	"github.com/golang-jwt/jwt/v5"
)

// SecretKey untuk menandatangani JWT (di dunia nyata, simpan di environment variable)
var SecretKey = []byte("my-super-secret-key-2025")

// SeedUsers = data user awal (simulasi database)
// Password "StrongPassword" di-hash dengan bcrypt 10 rounds
var Users = []models.User{
	{
		ID:       1,
		Name:     "User 1",
		Username: "user1",
		Password: hashPassword("StrongPassword"),
	},
}

// hashPassword meng-hash password menggunakan bcrypt dengan cost 10
func hashPassword(password string) string {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		panic(err)
	}
	return string(hash)
}

// LoginHandler menangani POST /api/auth/login
func LoginHandler(w http.ResponseWriter, r *http.Request) {
	// 1. Pastikan method POST
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Method not allowed"})
		return
	}

	// 2. Decode request body
	var req models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Invalid request body"})
		return
	}

	// 3. Cari user berdasarkan username
	var foundUser *models.User
	for i := range Users {
		if Users[i].Username == req.Username {
			foundUser = &Users[i]
			break
		}
	}

	// 4. Jika user tidak ditemukan ATAU password salah → 401
	if foundUser == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Unauthorized"})
		return
	}

	// 5. Verifikasi password dengan bcrypt
	err := bcrypt.CompareHashAndPassword([]byte(foundUser.Password), []byte(req.Password))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Unauthorized"})
		return
	}

	// 6. Buat JWT token dengan claims: id, name, username
	claims := jwt.MapClaims{
		"id":       foundUser.ID,
		"name":     foundUser.Name,
		"username": foundUser.Username,
		"exp":      time.Now().Add(1 * time.Hour).Unix(), 
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(SecretKey)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Failed to generate token"})
		return
	}

	// 7. Kirim response berhasil
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(models.LoginResponse{AccessToken: tokenString})
}

// GetMeHandler menangani GET /api/auth/me
// Endpoint ini HARUS dipanggil setelah AuthMiddleware
func GetMeHandler(w http.ResponseWriter, r *http.Request) {
	// Ambil data user dari context (yang sudah diset oleh AuthMiddleware)
	user, ok := r.Context().Value("user").(*models.User)
	if !ok || user == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(models.ErrorResponse{Error: "Unauthorized"})
		return
	}

	// Kirim data user (tanpa password!)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(user)
}