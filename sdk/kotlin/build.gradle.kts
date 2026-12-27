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
    implementation("org.json:json:20240303")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.1")
    // Certificates for the tests, and ML-DSA, which not every JDK has.
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin {
    jvmToolchain(17)
}

tasks.test {
    useJUnitPlatform()
    // The vectors that the Go package reads too.
    val vectors = rootDir.resolve("../../pkg/exportedauth/testdata/vectors.json")
    inputs.file(vectors)
    systemProperty("exportedauth.vectors", vectors.path)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
