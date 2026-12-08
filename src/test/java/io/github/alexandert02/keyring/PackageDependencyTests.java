package io.github.alexandert02.keyring;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;
import static org.assertj.core.api.Assertions.assertThat;

class PackageDependencyTests {

    private static final JavaClasses CLASSES = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("io.github.alexandert02.keyring");

    @Test
    void subpackagesAreFreeOfCycles() {
        // Given: one slice per keyring subpackage.
        ArchRule rule = slices().matching("io.github.alexandert02.keyring.(*)..").should().beFreeOfCycles();

        // When: the production classes are checked.
        var violations = rule.evaluate(CLASSES).getFailureReport().getDetails();

        // Then: no package depends on itself through another package.
        assertThat(violations).isEmpty();
    }

    @Test
    void onlyOuterPackagesUseTheRootPackage() {
        // Given: the root package holds the encryptor and reloader, which build on all inner packages.
        ArchRule rule = noClasses()
                .that().resideInAnyPackage("..keyring.crypto..", "..keyring.config..", "..keyring.source..",
                        "..keyring.ring..", "..keyring.metrics..")
                .should().dependOnClassesThat().resideInAPackage("io.github.alexandert02.keyring");

        // When: the production classes are checked.
        var violations = rule.evaluate(CLASSES).getFailureReport().getDetails();

        // Then: inner packages never reach back to the root package.
        assertThat(violations).isEmpty();
    }
}
