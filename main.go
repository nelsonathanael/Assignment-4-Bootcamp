package main

import (
	"net/http"

	"assignment4/handlers"
	"assignment4/middleware"
)

func main() {
	// Buat router menggunakan ServeMux bawaan Go
	mux := http.NewServeMux()

	// Endpoint login (tidak perlu auth)
	mux.HandleFunc("/api/auth/login", handlers.LoginHandler)

	// Endpoint /me (harus melalui AuthMiddleware)
	// Cara wrap handler dengan middleware:
	mux.Handle("/api/auth/me", middleware.AuthMiddleware(http.HandlerFunc(handlers.GetMeHandler)))

	// Jalankan server di port 8080
	println("Server running at http://localhost:8080")
	http.ListenAndServe(":8080", mux)
}