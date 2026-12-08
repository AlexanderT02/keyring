# Repository instructions

- Follow `PROJECT.md` for product requirements, but keep it untracked. The user's current instructions authorize local commits after each completed step and take precedence over the commit restriction in that file.
- Write code, comments, Javadoc, logs, exception messages, and README content in English.
- In Java code, statically import `Objects.isNull`, `Objects.nonNull`, `Objects.requireNonNull`, and `Objects.requireNonNullElse` when used. Do not use `== null` or `!= null`.
- Keep package-level JSpecify `@NullMarked`; annotate values with `@Nullable` only when `null` is part of their actual contract. Constructor inputs may be nullable even when the normalized record components are not.
- Use `requireNonNullElse(...)` for simple default values and wrap maps with `Map.copyOf(...)` when they must be immutable.
- Structure tests with Given/When/Then sections. Use exactly one `assertThat(...)` per test. Generate expected default values through a test generator's `defaultValues()` method and compare actual values against them.
- Use Java 25, Spring Boot 4.2.x, and Maven. Run `mvn verify` after each implementation step when Java 25 is available; report any environment limitation honestly. Prefer the checked-in Maven wrapper for warning-free Java 25 builds.
- Commit each verified implementation step with a focused message. Never add a `Co-authored-by` trailer or other co-author attribution to commits.
- Never commit `PROJECT.md`, generated files, downloaded JDKs, secrets, or credentials. Check staged files before every commit.
- Do not push commits unless the user asks for it.
