//! The core's executable is located by `partnerit_services::sidecar`. What stays here is the one check that needs this
//! crate's build: tauri-build copies the sidecar next to the window's executables.

#[cfg(test)]
mod tests {
    use partnerit_services::sidecar::file_name;

    #[test]
    fn this_build_has_the_core_next_to_its_executables() {
        // tauri-build copied the sidecar next to the build's executables (`target/<profile>`); a test binary is
        // deeper (`target/<profile>/deps`, or `target/<profile>/build/<crate>/<hash>/out` with Cargo's newer layout).
        let exe = std::env::current_exe().unwrap();
        let found = exe.ancestors().skip(1).take(6).find(|d| d.join(file_name()).is_file());
        assert!(found.is_some(), "no partnerit-core in the directories above {}", exe.display());
    }
}
