//! The app-facing API from Rust: the same flow the binding tests run.

#![cfg(feature = "test-server")]

use amanfold_ffi::{test_server::TestServer, *};

fn f(name: &str, value: &str) -> FieldInput {
    FieldInput {
        name: name.into(),
        value: value.into(),
    }
}

#[test]
fn signup_login_sync_rollback() {
    let server = TestServer::new();
    let new = create_account("correct horse battery".into()).unwrap();
    let id = new.account.account_id();
    let req = new.registration.request().unwrap();
    assert!(matches!(
        new.registration.request(),
        Err(AmanfoldError::WrongStep { .. })
    ));
    let up = new
        .registration
        .finish(server.registration_response(id.clone(), req).unwrap())
        .unwrap();
    let record = server.registration_record(up).unwrap();
    let me = new.account.public_keys();

    let nv = new.account.create_vault().unwrap();
    let saved = nv
        .vault
        .create_item(
            ItemKind::Login,
            vec![f("title", "Bank"), f("password", "pw")],
        )
        .unwrap();
    let m1 = nv.vault.sign_manifest(new.account.clone());

    let s = LoginSession::new(
        server.prelogin(new.bundle.clone()).unwrap(),
        "correct horse battery".into(),
        new.secret_key.clone(),
    )
    .unwrap();
    assert!(matches!(
        s.finish(vec![], None),
        Err(AmanfoldError::WrongStep { .. })
    ));
    let resp = server
        .login_response(id.clone(), record, s.start().unwrap())
        .unwrap();
    let out = s.finish(resp, Some(server.public_key())).unwrap();
    assert_eq!(
        server.login_finish(out.finalization).unwrap(),
        out.session_key
    );
    let acct2 = s.unlock(new.bundle.clone()).unwrap();
    let v2 = acct2
        .open_vault(nv.grant.clone(), me.clone(), None)
        .unwrap();
    v2.sync(m1.clone(), vec![saved.record.clone()], vec![me.clone()])
        .unwrap();
    let view = v2.item(saved.id.clone()).unwrap().unwrap();
    assert_eq!(view.kind, ItemKind::Login);
    assert!(
        view.fields
            .iter()
            .any(|x| x.name == "password" && x.concealed)
    );

    let e = v2
        .update_item(saved.id.clone(), vec![f("password", "new")], vec![])
        .unwrap();
    let m2 = v2.sign_manifest(acct2.clone());
    nv.vault.sync(m2, vec![e.record], vec![me.clone()]).unwrap();
    assert!(matches!(
        nv.vault.sync(m1, vec![saved.record], vec![me.clone()]),
        Err(AmanfoldError::Rollback { .. })
    ));
    assert!(matches!(
        nv.vault.item("not-a-uuid".into()),
        Err(AmanfoldError::InvalidArgument { .. })
    ));
    assert!(matches!(
        nv.vault.set_trashed(uuid_like(), true),
        Err(AmanfoldError::NotFound)
    ));
}

fn uuid_like() -> String {
    "00000000-0000-4000-8000-000000000000".into()
}

#[test]
fn errors_cross_the_boundary_as_kinds() {
    assert!(matches!(
        unlock_account(vec![1, 2, 3], "x".into(), "y".into()),
        Err(AmanfoldError::Malformed { .. })
    ));
    assert!(matches!(
        check_secret_key("A1-NOPE".into()),
        Err(AmanfoldError::InvalidCode { .. })
    ));
    assert!(matches!(
        quick_unlock(vec![], vec![0; 31], vec![]),
        Err(AmanfoldError::Malformed { .. }) | Err(AmanfoldError::InvalidArgument { .. })
    ));
}

#[test]
fn logins_for_url_and_lookalikes() {
    let new = create_account("correct horse battery".into()).unwrap();
    let v = new.account.create_vault().unwrap().vault;
    let bank = v
        .create_item(
            ItemKind::Login,
            vec![f("title", "Bank"), f("url", "https://www.bank.com/login")],
        )
        .unwrap();
    let other = v
        .create_item(
            ItemKind::Login,
            vec![
                f("title", "Bank (old)"),
                f("url", "https://legacy.example"),
                f("url.2", "https://bank.com"),
            ],
        )
        .unwrap();
    let trashed = v
        .create_item(ItemKind::Login, vec![f("url", "https://bank.com")])
        .unwrap();
    v.set_trashed(trashed.id.clone(), true).unwrap();
    // A note that mentions the URL is not a login.
    v.create_item(ItemKind::SecureNote, vec![f("url", "https://bank.com")])
        .unwrap();

    let m = v.logins_for_url("https://bank.com/signin".into());
    let ids: Vec<_> = m.iter().map(|x| x.item.id.clone()).collect();
    assert_eq!(ids, vec![other.id.clone(), bank.id.clone()]);
    assert_eq!(m[0].strength, SiteMatch::Origin);
    assert_eq!(m[1].strength, SiteMatch::Site);

    assert!(
        v.logins_for_url("https://bank.com.evil.io".into())
            .is_empty()
    );
    assert!(v.logins_for_url("http://bank.com".into()).is_empty());
    assert!(v.logins_for_url("file:///bank.com".into()).is_empty());

    assert_eq!(
        v.lookalike_sites("https://bank-secure.com".into()),
        vec!["bank.com"]
    );
    assert_eq!(
        v.lookalike_sites("https://bаnk.com".into()),
        vec!["bank.com"]
    );
    assert!(v.lookalike_sites("https://bank.com".into()).is_empty());
    assert!(v.lookalike_sites("https://unrelated.org".into()).is_empty());

    assert_eq!(
        site_match("bank.com".into(), "https://www.bank.com".into()),
        SiteMatch::Site
    );
    let p = page_site("https://www.bаnk.com/x".into()).unwrap();
    assert_ne!(p.host, p.display_host);
    assert!(page_site("javascript:alert(1)".into()).is_none());
}

#[test]
fn logins_for_android_apps() {
    let new = create_account("correct horse battery".into()).unwrap();
    let v = new.account.create_vault().unwrap().vault;
    let app = android_app_url("com.bank.mobile".into(), vec![3u8; 32]).unwrap();
    assert_eq!(
        android_app_package(app.clone()).as_deref(),
        Some("com.bank.mobile")
    );
    assert!(android_app_package("https://bank.com".into()).is_none());
    assert!(android_app_url("not a package".into(), vec![3u8; 32]).is_err());

    let saved = v
        .create_item(
            ItemKind::Login,
            vec![
                f("title", "Bank"),
                f("url", "https://bank.com"),
                f("url.2", &app),
            ],
        )
        .unwrap();
    v.create_item(ItemKind::Login, vec![f("url", "https://bank.com")])
        .unwrap();

    let m = v.logins_for_app(app.clone());
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].item.id, saved.id);

    // Same package name, other signing key: a sideloaded impostor gets nothing.
    let impostor = android_app_url("com.bank.mobile".into(), vec![4u8; 32]).unwrap();
    assert!(v.logins_for_app(impostor).is_empty());
    // A website address is not an app, and the app address is not a website.
    assert!(v.logins_for_app("https://bank.com".into()).is_empty());
    assert_eq!(v.logins_for_url("https://bank.com".into()).len(), 2);

    v.set_trashed(saved.id, true).unwrap();
    assert!(v.logins_for_app(app).is_empty());
}

#[test]
fn grant_names_its_granter() {
    let owner = create_account("owner password one".into()).unwrap();
    let member = create_account("member password two".into()).unwrap();
    let nv = owner.account.create_vault().unwrap();
    let theirs = member.account.public_keys();
    let grant = owner.account.grant_vault(nv.vault.clone(), theirs).unwrap();
    let granter = grant_granter(grant.clone()).unwrap();
    assert_eq!(granter, owner.account.public_keys());
    assert_eq!(
        fingerprint(granter.clone()).unwrap(),
        owner.account.fingerprint()
    );
    member
        .account
        .open_vault(grant.clone(), granter, None)
        .unwrap();
    // Someone else's keys do not open it.
    assert!(
        member
            .account
            .open_vault(grant, member.account.public_keys(), None)
            .is_err()
    );
    assert!(grant_granter(vec![1, 2, 3]).is_err());
}

#[test]
fn import_export_and_copy() {
    let account = create_account("owner password one".into()).unwrap().account;
    let v = account.create_vault().unwrap().vault;
    let bad = |d: &[u8]| match ImportFile::new(d.to_vec(), None) {
        Err(AmanfoldError::Import { reason }) => reason,
        _ => panic!("accepted"),
    };
    assert_eq!(bad(b"hello"), "unknown_format");
    let csv = b"name,url,username,password\nForum,https://forum.example/,sara,pw-9\n";
    let file = ImportFile::new(csv.to_vec(), None).unwrap();
    assert_eq!((file.summary().logins, file.summary().cards), (1, 0));
    let r = v.import_items(file.clone());
    assert_eq!((r.saved.len(), r.duplicates, r.failed), (1, 0, 0));
    assert_eq!(v.import_items(file).duplicates, 1);

    let e = Exporter::new();
    e.add_vault(v.clone());
    let out = e
        .finish(ExportFormat::Backup, Some("backup password 1".into()))
        .unwrap();
    assert_eq!((out.items, out.left_out), (1, 0));
    assert!(import_needs_password(out.data.clone()));
    assert!(!import_needs_password(csv.to_vec()));
    assert!(matches!(
        ImportFile::new(out.data.clone(), Some("another password".into())),
        Err(AmanfoldError::Decrypt)
    ));
    let other = account.create_vault().unwrap().vault;
    let back = ImportFile::new(out.data, Some("backup password 1".into())).unwrap();
    assert_eq!(other.import_items(back).saved.len(), 1);

    // A copy is a new item with the same fields, in the other vault only.
    let copy = other.copy_item(v.clone(), r.saved[0].id.clone()).unwrap();
    assert_ne!(copy.id, r.saved[0].id);
    assert!(v.item(copy.id.clone()).unwrap().is_none());
    assert_eq!(
        other.item(copy.id).unwrap().unwrap().fields,
        v.item(r.saved[0].id.clone()).unwrap().unwrap().fields
    );
    // Within one vault too, without waiting on itself.
    v.copy_item(v.clone(), r.saved[0].id.clone()).unwrap();
}
