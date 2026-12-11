package fr.rmrtechs.oauth2.resourceserver.hello.dto;

/** Greeting personalized with the token subject (ADR-04). */
public record HelloResponse(String message) {
}
