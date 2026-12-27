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
    // The vectors are JSON.
    testImplementation("org.json:json:20240303")
    // Certificates for the tests, and ML-DSA, which not every JDK has.
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin {
    jvmToolchain(17)
}

// The tests talk to Go programs: the truststrap command, and the peer that the
// exporter is compared with. `make test-sdk-kotlin` builds both first.
val truststrapBin = rootDir.resolve("../../bin/truststrap").normalize()
val exporterPeerBin = rootDir.resolve("../../bin/exporter-peer").normalize()

tasks.withType<Test>().configureEach {
    inputs.files(truststrapBin, exporterPeerBin)
    systemProperty("truststrap.bin", truststrapBin.path)
    systemProperty("truststrap.exporterPeer", exporterPeerBin.path)

    // The vectors that the Go package reads too.
    val vectors = rootDir.resolve("../../pkg/exportedauth/testdata/vectors.json").normalize()
    inputs.file(vectors)
    systemProperty("exportedauth.vectors", vectors.path)
}

fun javaVersion(version: Int) = javaToolchains.launcherFor {
    languageVersion.set(JavaLanguageVersion.of(version))
}

// The library is compiled for Java 17, and the tests run on Java 25 because it
// is the first release with a TLS exporter.
tasks.test {
    javaLauncher.set(javaVersion(25))
    useJUnitPlatform { excludeTags("no-exporter") }
}

// The same tests on the oldest Java the library supports. It has no exporter.
val testJava17 by tasks.registering(Test::class) {
    description = "Runs the tests on Java 17."
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    javaLauncher.set(javaVersion(17))
    useJUnitPlatform { excludeTags("exporter") }
}

// Every way to run the tests runs both.
tasks.test { finalizedBy(testJava17) }
tasks.check { dependsOn(testJava17) }

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
