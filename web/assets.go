package web

import "embed"

// Assets contains the built client-side assets served by the application.
//
//go:embed static/*
var Assets embed.FS
