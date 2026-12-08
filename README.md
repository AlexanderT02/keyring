# Keyring Spring Boot Starter

This project is a Spring Boot 4.2 starter for named encryption key rings. The project is under construction; the current milestone provides the Maven build, configuration binding, and auto-configuration bootstrap. Encryption and rotation are not available yet.

## Requirements

- Java 25
- Maven 3.9 or newer

Run `mvn verify` to build and test the starter. The library is meant to be added to a Spring Boot application, not launched as a standalone server. The `examples/demo` directory contains a small application for checking that Spring starts with the starter on its classpath.

## Demo

Run `mvn install`, then `mvn -f examples/demo/pom.xml spring-boot:run`.

The starter currently binds `keyring.reload-interval`, `keyring.warn-before`, and `keyring.rings`. The remaining keyring behavior will be added in later implementation steps.
