use std::process::Command;

#[test]
fn workflows_pass_zizmor() {
    assert!(
        Command::new("scripts/check-zizmor.sh")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn pre_commit_checks_staged_workflows() {
    assert!(Command::new("tests/zizmor.sh").status().unwrap().success());
}
