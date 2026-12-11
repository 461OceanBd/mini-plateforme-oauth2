# syntax=docker/dockerfile:1

# Multi-stage build (ADR-11): the image is built from sources with the Maven wrapper, so a fresh
# clone only needs Docker. The runtime image carries a JRE and the jar, no JDK, Maven or sources.

FROM eclipse-temurin:25-jdk AS build
WORKDIR /workspace
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
COPY src/ src/
# Tests are not run here: they run with ./mvnw verify and in CI (ADR-16).
# "sh ./mvnw" does not depend on the executable bit, which a Windows checkout may not carry.
# The cache mount keeps the Maven repository between builds without putting it in a layer.
RUN --mount=type=cache,target=/root/.m2 \
    sh ./mvnw -B -DskipTests package && cp target/*.jar app.jar

FROM eclipse-temurin:25-jre
RUN groupadd --system app && useradd --system --gid app --no-create-home app
WORKDIR /app
COPY --from=build /workspace/app.jar app.jar
# The service does not need root.
USER app
EXPOSE 9000
ENTRYPOINT ["java", "-jar", "app.jar"]
