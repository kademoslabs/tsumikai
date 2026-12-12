package main

import (
	"log"
	"net/http"

	"example.com/tsumikai/go-chi/routes"
)

func main() {
	log.Fatal(http.ListenAndServe(":8080", routes.NewRouter()))
}
