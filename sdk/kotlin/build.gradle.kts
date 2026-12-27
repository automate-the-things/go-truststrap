plugins {
    kotlin("jvm") version "1.9.22"
    `maven-publish`
}

group = "com.automatethethings.truststrap"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin {
    jvmToolchain(17)
}

// The tests fetch from the Go server, so they need the truststrap command.
// `make test-sdk-kotlin` builds it first.
val truststrapBin = rootDir.resolve("../../bin/truststrap").normalize()

// The pins that the Go tests compute too.
val spkiPinVectors = rootDir.resolve("../../testdata/spki-pins.txt").normalize()

tasks.test {
    useJUnitPlatform()
    inputs.file(spkiPinVectors)
    systemProperty("truststrap.spkiPinVectors", spkiPinVectors.path)
    inputs.file(truststrapBin)
    systemProperty("truststrap.bin", truststrapBin.path)

    // -PtestJavaVersion=25 runs the tests on a Java that has the TLS exporter.
    providers.gradleProperty("testJavaVersion").orNull?.let { version ->
        javaLauncher.set(javaToolchains.launcherFor {
            languageVersion.set(JavaLanguageVersion.of(version))
        })
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
