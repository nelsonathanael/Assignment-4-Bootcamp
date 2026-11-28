package middleware

import (
	"context"
	"net/http"
	"strings"

	"assignment4/handlers"
	"assignment4/models"

	"github.com/golang-jwt/jwt/v5"
)

// AuthMiddleware memvalidasi JWT token dari header Authorization
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Ambil header Authorization
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}

		// 2. Parse format "Bearer <token>"
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}

		tokenString := parts[1]

		// 3. Parse dan validasi token
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			// Pastikan algoritma yang digunakan sesuai (HS256)
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, jwt.ErrSignatureInvalid
			}
			return handlers.SecretKey, nil
		})

		if err != nil || !token.Valid {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}

		// 4. Ambil claims dari token
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}

		// 5. Cek apakah token expired (jwt.Parse otomatis cek exp, 
		//    tapi kita juga bisa cek manual jika ada claim "exp")
		//    Untuk tugas ini, kita tidak set expiry, jadi token tidak akan expired.
		//    Kalau mau tambah expiry, tambahkan claim "exp" saat buat token.

		// 6. Cari user berdasarkan ID dari claims
		userID := int(claims["id"].(float64))
		var foundUser *models.User
		for i := range handlers.Users {
			if handlers.Users[i].ID == userID {
				foundUser = &handlers.Users[i]
				break
			}
		}

		if foundUser == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"Unauthorized"}`))
			return
		}

		// 7. Simpan user ke context, lanjut ke handler berikutnya
		ctx := context.WithValue(r.Context(), "user", foundUser)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}