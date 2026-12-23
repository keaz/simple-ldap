//! # Test cases
//!
//! Integration test cases using a plain `LdapClient`,
//! or really something that dereferences into it.
//!
//! The functions in this file are basically test bodies, and cannot be run directly.
//! They should be called from other testing modules.
//! The point of this is to allow running the same test cases with and without pooling.
//!
//! **All the test cases in this file should be run with and without pooling!**
//! Pay attention to this especially when adding tests cases.
//!
//!
//! ## Idempotence
//!
//! Tests in this file should be **idempotent.**
//! I.e. running the test twice against the same LDAP server should yield identical test results.
//!
//! This is needed for the above mentioned running of same tests with and without pooling.
//!
//! It's enough to satisfy this requirement probabilistically e.g. by using random names
//! that are unlikely to collide.
//!
//!
//! ## Parallelism
//!
//! The tests need to be able run in parallel. This includes multiple instances of the same test.
//! This is required when running these with a pool.
//!
//! In practice this mostly follows from idempotency.
//!
//!
//! ## DerefMut
//!
//! The test case functions don't create LdapClients themselves, but take them from outside
//! as `DerefMut<Target = LdapClient>`. This way we can utilize the same test cases with
//! pooled and plain clients.
//!
//! When calling these with plain `LdapClient`, wrap it in a `Box`.

use anyhow::anyhow;
use futures::{StreamExt, TryStreamExt};
use itertools::Itertools;
use rand::RngExt;
use serde::Deserialize;
use serde_aux::serde_introspection::serde_introspect;
use std::{
    collections::HashSet,
    num::{NonZero, NonZeroU16},
    ops::DerefMut,
    str::FromStr,
    sync::Once,
};
use tracing::Level;
use tracing_subscriber::fmt::format::FmtSpan;
use url::Url;
use uuid::Uuid;

use simple_ldap::{
    AuthenticationResult, Error, GroupObjectClass, LdapClient, LdapConfig, NonEmptyStr, SimpleDN, SortBy, filter::{ContainsFilter, EqFilter}, ldap3::{LdapError, Mod, Scope},
};

// LDAP result codes that the tests expect from the server.
// See RFC 4511, appendix A.1.
const NO_SUCH_ATTRIBUTE: u32 = 16;
const ATTRIBUTE_OR_VALUE_EXISTS: u32 = 20;
const INVALID_ATTRIBUTE_SYNTAX: u32 = 21;
const NOT_ALLOWED_ON_NON_LEAF: u32 = 66;

pub async fn test_create_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([uid.as_str()])),
        ("cn", HashSet::from(["Kasun"])),
        ("sn", HashSet::from(["Ranasingh"])),
    ];

    client
        .create(uid.as_str(), "ou=people,dc=example,dc=com", data)
        .await?;

    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct User {
    pub dn: SimpleDN,
    pub uid: String,
    pub cn: String,
    pub sn: String,
}

#[derive(Deserialize)]
pub struct MultiValueUser {
    #[expect(
        dead_code,
        reason = "Having this here will still test the deserialization."
    )]
    pub dn: SimpleDN,
    #[serde(rename = "objectClass")]
    pub object_class: Vec<String>,
    pub uid: Vec<String>,
}

pub async fn test_search_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let name_filter = EqFilter::from("cn".to_string(), "Sam".to_string());
    let user: Result<User, Error> = client
        .search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            vec!["cn", "sn", "uid"],
        )
        .await;

    let user = user.unwrap();

    let dn =
        SimpleDN::from_str("uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com")?;

    assert_eq!(user.cn, "Sam");
    assert_eq!(user.sn, "Smith");
    assert_eq!(user.dn, dn);

    Ok(())
}

pub async fn test_search_multi_valued<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let filter = EqFilter::from(
        "uid".to_string(),
        "f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5".to_string(),
    );
    let attributes = vec!["objectClass", "uid"];
    let user: MultiValueUser = client
        .search_multi_valued(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &filter,
            &attributes,
        )
        .await?;

    assert_eq!(
        user.uid,
        vec![String::from("f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5")]
    );
    assert!(user.object_class.contains(&String::from("inetorgperson")));
    assert!(
        user.object_class
            .contains(&String::from("organizationalPerson"))
    );

    Ok(())
}

pub async fn test_search_no_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let name_filter = EqFilter::from("cn".to_string(), "SamX".to_string());
    let user: Result<User, Error> = client
        .search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &vec!["cn", "sn", "uid"],
        )
        .await;
    assert!(user.is_err());
    let er = user.err().unwrap();
    match er {
        Error::NotFound(_) => Ok(()),
        _ => Err(anyhow!("Unexpected error")),
    }
}

pub async fn test_search_multiple_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let name_filter = EqFilter::from("cn".to_string(), "James".to_string());
    let user: Result<User, Error> = client
        .search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &vec!["cn", "sn", "uid"],
        )
        .await;
    assert!(user.is_err());
    let er = user.err().unwrap();
    match er {
        Error::MultipleResults(_) => Ok(()),
        _ => Err(anyhow!("Unexpected error")),
    }
}

pub async fn test_update_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let data = vec![
        Mod::Replace("cn", HashSet::from(["Jhon_Update"])),
        Mod::Replace("sn", HashSet::from(["Eliet_Update"])),
    ];
    client
        .update(
            "e219fbc0-6df5-4bc3-a6ee-986843bb157e",
            "ou=people,dc=example,dc=com",
            data,
            Option::None,
        )
        .await?;

    Ok(())
}

pub async fn test_update_no_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let data = vec![
        Mod::Replace("cn", HashSet::from(["Jhon_Update"])),
        Mod::Replace("sn", HashSet::from(["Eliet_Update"])),
    ];
    let result = client
        .update(
            "032a26b4-9f00-4a29-99c8-15d463a29290",
            "ou=people,dc=example,dc=com",
            data,
            Option::None,
        )
        .await;
    assert!(result.is_err());
    let er = result.err().unwrap();
    match er {
        Error::NotFound(_) => Ok(()),
        _ => Err(anyhow!("Unexpected error")),
    }
}

pub async fn test_update_uid_record<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // First create a user to update.
    // A create_user method would be nice.. 🤔
    let original_uid = random_uid();
    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([original_uid.as_str()])),
        ("cn", HashSet::from(["Update"])),
        ("sn", HashSet::from(["Me"])),
    ];

    let base = String::from("ou=people,dc=example,dc=com");

    client
        .create(original_uid.as_str(), base.as_str(), data)
        .await?;

    let new_cn = "I'm";
    let new_sn = "Updated";

    let data = vec![
        Mod::Replace("cn", HashSet::from([new_cn])),
        Mod::Replace("sn", HashSet::from([new_sn])),
    ];
    let new_uid = random_uid();

    // This is the call we're testing.
    client
        .update(
            original_uid.as_str(),
            base.as_str(),
            data,
            Option::Some(new_uid.as_str()),
        )
        .await?;

    let name_filter = EqFilter::from("uid".to_string(), new_uid);
    let user: User = client
        .search(
            base.as_str(),
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &vec!["cn", "sn", "uid"],
        )
        .await?;

    assert_eq!(user.cn, new_cn);
    assert_eq!(user.sn, new_sn);

    Ok(())
}

/// A modify that the server rejects must be reported as `Error::Update`.
/// Regression test for issue #69.
pub async fn test_update_existing_value<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    create_test_user(&mut client, &uid, base).await?;

    let data = || vec![Mod::Add("description", HashSet::from(["test"]))];
    let first = client.update(&uid, base, data(), None).await;
    // The value now exists, so adding it again fails with attributeOrValueExists.
    let second = client.update(&uid, base, data(), None).await;

    client.delete(&uid, base).await?;

    first?;
    expect_update_error(second, ATTRIBUTE_OR_VALUE_EXISTS)
}

/// `update` with no modifications and a new uid only renames the entry.
/// Servers reject an empty modify request, so `update` must not send one.
pub async fn test_update_rename_only<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let new_uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    create_test_user(&mut client, &uid, base).await?;

    let result = client.update(&uid, base, Vec::new(), Some(&new_uid)).await;

    let original_exists = user_exists(&mut client, &uid, base).await?;
    let renamed_exists = user_exists(&mut client, &new_uid, base).await?;

    // Only one of these entries exists, whatever the result.
    for existing_uid in [&uid, &new_uid] {
        let _ = client.delete(existing_uid, base).await;
    }

    result?;
    assert!(!original_exists, "The original uid must be gone.");
    assert!(renamed_exists, "The user must be renamed.");

    Ok(())
}

/// When the modify part of `update` fails, the rename part must not run.
/// Regression test for issue #69.
pub async fn test_update_failure_skips_rename<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let new_uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    create_test_user(&mut client, &uid, base).await?;

    // The user has no description, so deleting one fails with noSuchAttribute.
    let data = vec![Mod::Delete("description", HashSet::from(["absent"]))];
    let result = client.update(&uid, base, data, Some(&new_uid)).await;

    let original_exists = user_exists(&mut client, &uid, base).await?;
    let renamed_exists = user_exists(&mut client, &new_uid, base).await?;

    // Only one of these entries exists, whatever the result.
    for existing_uid in [&uid, &new_uid] {
        let _ = client.delete(existing_uid, base).await;
    }

    expect_update_error(result, NO_SUCH_ATTRIBUTE)?;
    assert!(original_exists, "The user must keep its original uid.");
    assert!(!renamed_exists, "The user must not be renamed.");

    Ok(())
}

pub async fn streaming_search<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let name_filter = EqFilter::from("cn".to_string(), "James".to_string());
    let attra = vec!["cn", "sn", "uid"];
    let stream = client
        .streaming_search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attra,
            None,
            Vec::new(),
        )
        .await?;

    let mut pinned_stream = Box::pin(stream);

    let mut count = 0;
    while let Some(record) = pinned_stream.next().await {
        match record {
            Ok(record) => {
                let _ = record.to_record::<User>().unwrap();
                count += 1;
            }
            Err(_) => {
                break;
            }
        }
    }

    assert!(count == 2);

    Ok(())
}

// Can be used as an example value where one is needed.
// Shouldn't be too big so that the searches actually get more than one page.
const PAGE_SIZE: NonZeroU16 = NonZero::new(2).unwrap();

pub async fn streaming_search_paged<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // enable_tracing_subscriber();

    let name_filter = ContainsFilter::from("cn".to_string(), "J".to_string());
    let attributes = serde_introspect::<SlimUser>();
    let stream = client
        .streaming_search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            // Testing with a pagesize smaller than the result set so that we actually see
            // multiple pages.
            Some(PAGE_SIZE),
            Vec::new(),
        )
        .await?;

    let count = stream
        .and_then(async |record| record.to_record())
        .try_fold(0, async |sum, _: SlimUser| Ok(sum + 1))
        .await?;

    assert_eq!(count, 3);

    Ok(())
}

/// Simple user representation that can be used to deserialize test users.
#[derive(Debug, Deserialize)]
pub struct SlimUser {
    // pub dn: SimpleDN,
    pub cn: String,
    pub sn: String,
}

pub async fn sorted_paged_search<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // enable_tracing_subscriber();

    // Getting all users from a separate OU.
    let base = "ou=analognowhere,ou=people,dc=example,dc=com";
    let name_filter = EqFilter::from("objectClass".to_string(), "person".to_string());
    let attributes = serde_introspect::<SlimUser>();
    let cn_sort = vec![SortBy {
        attribute: "cn".to_owned(),
        reverse: false,
    }];

    let stream = client
        .streaming_search(
            base,
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            // Testing with a pagesize smaller than the result set so that we actually see
            // multiple pages.
            Some(PAGE_SIZE),
            cn_sort,
        )
        .await?;

    let results: Vec<SlimUser> = stream
        .and_then(async |record| record.to_record())
        .try_collect()
        .await?;

    // Just a bit of debugging.
    println!(
        "Results sorted by CN: {:?}",
        results.iter().map(|SlimUser { cn, .. }| cn).format(", ")
    );

    assert!(!results.is_empty());
    assert!(results.is_sorted_by_key(|SlimUser { cn, .. }| cn.to_owned()));

    // And then another sort attribute just to rule out chance.

    let sn_sort = vec![SortBy {
        attribute: "sn".to_owned(),
        reverse: false,
    }];

    let stream = client
        .streaming_search(
            base,
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            // Testing with a pagesize smaller than the result set so that we actually see
            // multiple pages.
            Some(PAGE_SIZE),
            sn_sort,
        )
        .await?;

    let results: Vec<SlimUser> = stream
        .and_then(async |record| record.to_record())
        .try_collect()
        .await?;

    // Just a bit of debugging.
    println!(
        "Results sorted by SN: {:?}",
        results.iter().map(|SlimUser { sn, .. }| sn).format(", ")
    );

    assert!(!results.is_empty());
    assert!(results.is_sorted_by_key(|SlimUser { sn, .. }| sn.to_owned()));

    Ok(())
}

pub async fn sorted_paged_search_reverse<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // enable_tracing_subscriber();

    // Getting all users from a separate OU.
    let base = "ou=analognowhere,ou=people,dc=example,dc=com";
    let name_filter = EqFilter::from("objectClass".to_string(), "person".to_string());
    let attributes = serde_introspect::<SlimUser>();
    let sort = vec![SortBy {
        attribute: "cn".to_owned(),
        // This is the key bit in this test.
        reverse: true,
    }];

    let stream = client
        .streaming_search(
            base,
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            // Testing with a pagesize smaller than the result set so that we actually see
            // multiple pages.
            Some(PAGE_SIZE),
            sort,
        )
        .await?;

    let results: Vec<SlimUser> = stream
        .and_then(async |record| record.to_record())
        .try_collect()
        .await?;

    // Just a bit of debugging.
    println!(
        "Results: {:?}",
        results.iter().map(|SlimUser { cn, .. }| cn).format(", ")
    );

    assert!(!results.is_empty());

    let reversed_results = results.into_iter().rev();
    assert!(reversed_results.is_sorted_by_key(|SlimUser { cn, .. }| cn.to_owned()));

    Ok(())
}

pub async fn test_search_stream_drop<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // Here we always want to trace.
    enable_tracing_subscriber();

    // Getting all users from a separate OU.
    let base = "ou=analognowhere,ou=people,dc=example,dc=com";
    let name_filter = ContainsFilter::from("cn".to_string(), "J".to_string());
    let attributes = serde_introspect::<SlimUser>();
    let stream = client
        .streaming_search(
            base,
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            // Testing with a pagesize smaller than the result set so that we actually see
            // multiple pages. Expecting 3 in total.
            Some(PAGE_SIZE),
            Vec::new(),
        )
        .await?;

    let mut pinned_stream = Box::pin(stream);

    // Get one element from the stream.
    pinned_stream.try_next().await?;

    // Then just let it drop.
    // This won't actually ever fail, but you can see the tracing log that no errors occurred.
    Ok(())
}

pub async fn test_streaming_search_no_records<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    enable_tracing_subscriber();

    let name_filter = EqFilter::from("cn".to_string(), "NonExistent".to_string());
    let attributes = serde_introspect::<SlimUser>();
    let stream = client
        .streaming_search(
            "ou=people,dc=example,dc=com",
            simple_ldap::ldap3::Scope::OneLevel,
            &name_filter,
            &attributes,
            None,
            Vec::new(),
        )
        .await?;

    let count = stream
        .and_then(async |record| record.to_record())
        .try_fold(0, async |sum, _: SlimUser| Ok(sum + 1))
        .await?;

    assert_eq!(count, 0);

    Ok(())
}

pub async fn test_delete<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // First create a user to delete.
    // A create_user method would be nice.. 🤔
    let uid = random_uid();
    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([uid.as_str()])),
        ("cn", HashSet::from(["Delete"])),
        ("sn", HashSet::from(["Me"])),
    ];

    let base = String::from("ou=people,dc=example,dc=com");

    client.create(uid.as_str(), base.as_str(), data).await?;

    // This is what we are really testing.
    client.delete(uid.as_str(), base.as_str()).await?;

    Ok(())
}

pub async fn test_no_record_delete<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let result = client
        .delete(
            "4d9b08fe-9a14-4df0-9831-ea9992837f0x",
            "ou=people,dc=example,dc=com",
        )
        .await;
    assert!(result.is_err());
    let er = result.err().unwrap();
    match er {
        Error::NotFound(_) => Ok(()),
        _ => Err(anyhow!("Unknown error")),
    }
}

/// A delete that the server rejects must be reported as `Error::Delete`.
/// Regression test for issue #69.
pub async fn test_delete_non_leaf<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let parent_uid = random_uid();
    let child_uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    let parent_dn = format!("uid={parent_uid},{base}");

    create_test_user(&mut client, &parent_uid, base).await?;
    create_test_user(&mut client, &child_uid, &parent_dn).await?;

    // The parent has a child, so the delete fails with notAllowedOnNonLeaf.
    let result = client.delete(&parent_uid, base).await;

    client.delete(&child_uid, &parent_dn).await?;
    client.delete(&parent_uid, base).await?;

    expect_delete_error(result, NOT_ALLOWED_ON_NON_LEAF)
}

pub async fn test_create_group<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let name = append_random_id("test_group");
    client
        .create_group(name.as_str(), "dc=example,dc=com", "Some Description")
        .await?;

    Ok(())
}

pub async fn test_add_users_to_group<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let group_name = append_random_id("user_add_test_group");
    let group_dn = format!("cn={group_name},dc=example,dc=com");

    client
        .create_group(group_name.as_str(), "dc=example,dc=com", "Some Decription")
        .await?;

    client
        .add_users_to_group(
            vec![
                "uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com",
                "uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com",
            ],
            group_dn.as_str(),
        )
        .await?;

    // Could check here that they are actually in the group.

    Ok(())
}

pub async fn test_get_members<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // Let's first prepare a group.

    let group_name = append_random_id("get_members_group");
    let group_ou = String::from("dc=example,dc=com");
    let group_dn = format!("cn={group_name},{group_ou}");

    client
        .create_group(group_name.as_str(), group_ou.as_str(), "Some Decription 2")
        .await?;

    client
        .add_users_to_group(
            vec![
                "uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com",
                "uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com",
            ],
            group_dn.as_str(),
        )
        .await?;

    // This is what we are testing.
    let users: Vec<User> = client
        .get_members(
            group_dn.as_str(),
            group_ou.as_str(),
            Scope::Subtree,
            &vec!["cn", "sn", "uid"],
        )
        .await?;

    assert_eq!(users.len(), 2);
    let user_count = users
        .iter()
        .filter(|user| {
            user.uid == "f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5"
                || user.uid == "e219fbc0-6df5-4bc3-a6ee-986843bb157e"
        })
        .count();
    assert_eq!(user_count, 2);

    Ok(())
}

pub async fn test_remove_users_from_group<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    // Let's first prepare a group.

    let group_name = append_random_id("get_members_group");
    let group_ou = String::from("dc=example,dc=com");
    let group_dn = format!("cn={group_name},{group_ou}");

    client
        .create_group(group_name.as_str(), group_ou.as_str(), "Some Decription 2")
        .await?;

    client
        .add_users_to_group(
            vec![
                "uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com",
                "uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com",
            ],
            group_dn.as_str(),
        )
        .await?;

    // This is what we are testing here.
    client
        .remove_users_from_group(
            group_dn.as_str(),
            vec![
                "uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com",
                "uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com",
            ],
        )
        .await?;

    // Currently the library doesn't seem to able to handle empty groups so the
    // verification below is commented out.

    // let users = client
    //     .get_members::<User>(
    //         group_dn.as_str(),
    //         group_ou.as_str(),
    //         Scope::Subtree,
    //         &vec!["cn", "sn", "uid"],
    //     )
    //     .await?;

    // assert!(users.is_empty(), "The users weren't removed from the group.");

    Ok(())
}

/// Adding a member that the server rejects must be reported as `Error::Update`.
/// Regression test for issue #69.
pub async fn test_add_invalid_user_to_group<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let group_name = append_random_id("invalid_member_group");
    let group_ou = "dc=example,dc=com";
    let group_dn = format!("cn={group_name},{group_ou}");

    client
        .create_group(&group_name, group_ou, "Some Description")
        .await?;

    // `member` holds DNs, so the server rejects this value with invalidAttributeSyntax.
    let result = client
        .add_users_to_group(vec!["not a dn"], &group_dn)
        .await;

    expect_update_error(result, INVALID_ATTRIBUTE_SYNTAX)
}

/// Removing a user that isn't a member must be reported as `Error::Update`.
/// Regression test for issue #69.
pub async fn test_remove_non_member_from_group<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let group_name = append_random_id("non_member_group");
    let group_ou = "dc=example,dc=com";
    let group_dn = format!("cn={group_name},{group_ou}");

    client
        .create_group(&group_name, group_ou, "Some Description")
        .await?;
    client
        .add_users_to_group(
            vec!["uid=f92f4cb2-e821-44a4-bb13-b8ebadf4ecc5,ou=people,dc=example,dc=com"],
            &group_dn,
        )
        .await?;

    // This user isn't a member, so the server answers with noSuchAttribute.
    let result = client
        .remove_users_from_group(
            &group_dn,
            vec!["uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com"],
        )
        .await;

    expect_update_error(result, NO_SUCH_ATTRIBUTE)
}

pub async fn test_associated_groups<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let result = client
        .get_associated_groups(
            "ou=group,dc=example,dc=com",
            "uid=e219fbc0-6df5-4bc3-a6ee-986843bb157e,ou=people,dc=example,dc=com",
            GroupObjectClass::default(),
        )
        .await?;

    assert_eq!(result.len(), 2);

    Ok(())
}

pub async fn test_authenticate_success<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let password = format!("secret-{uid}");
    let base = "ou=people,dc=example,dc=com";

    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([uid.as_str()])),
        ("cn", HashSet::from(["Auth"])),
        ("sn", HashSet::from(["Tester"])),
        ("userPassword", HashSet::from([password.as_str()])),
    ];

    client.create(uid.as_str(), base, data).await?;

    let filter = EqFilter::from("uid".to_string(), uid.clone());
    let auth_result = client
        .authenticate(base, Scope::OneLevel, &filter, "entryDN", non_empty(&password)?)
        .await;

    client.delete(uid.as_str(), base).await?;

    assert_eq!(auth_result?, AuthenticationResult::Success);

    Ok(())
}

pub async fn test_authenticate_wrong_password<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let password = format!("secret-{uid}");
    let base = "ou=people,dc=example,dc=com";

    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([uid.as_str()])),
        ("cn", HashSet::from(["Auth"])),
        ("sn", HashSet::from(["Tester"])),
        ("userPassword", HashSet::from([password.as_str()])),
    ];

    client.create(uid.as_str(), base, data).await?;

    let filter = EqFilter::from("uid".to_string(), uid.clone());
    let auth_result = client
        .authenticate(base, Scope::OneLevel, &filter, "entryDN", non_empty("definitely-wrong")?)

        .await;

    client.delete(uid.as_str(), base).await?;

    assert_eq!(auth_result?, AuthenticationResult::WrongPassword);

    Ok(())
}

/// A failed bind leaves the connection anonymous (RFC 4513, section 4).
/// After a wrong password, `authenticate` must restore the original user,
/// so that writes that need its rights still work.
pub async fn test_authenticate_wrong_password_keeps_bind<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    create_test_user(&mut client, &uid, base).await?;

    let filter = EqFilter::from("uid".to_string(), uid.clone());
    let auth_result = client
        .authenticate(base, Scope::OneLevel, &filter, "entryDN", non_empty("definitely-wrong")?)
        .await?;
    assert_eq!(auth_result, AuthenticationResult::WrongPassword);

    // Anonymous users can't modify entries, so this fails with
    // insufficientAccessRights unless the original user was restored.
    let data = vec![Mod::Replace("description", HashSet::from(["after auth"]))];
    client.update(&uid, base, data, None).await?;

    client.delete(&uid, base).await?;

    Ok(())
}

/// If the server drops the connection during the user bind, `authenticate`
/// must return an error, not panic.
pub async fn test_authenticate_dropped_connection<Client: DerefMut<Target = LdapClient>>(
    mut client: Client,
) -> anyhow::Result<()> {
    let uid = random_uid();
    let base = "ou=people,dc=example,dc=com";
    create_test_user(&mut client, &uid, base).await?;

    // OpenDJ closes the connection on requests over its maximum request size (5 MB by default).
    let oversized_password = "x".repeat(6 * 1024 * 1024);
    let filter = EqFilter::from("uid".to_string(), uid.clone());
    let auth_result = client
        .authenticate(base, Scope::OneLevel, &filter, "entryDN", non_empty(&oversized_password)?)
        .await;

    // The connection of `client` is closed, so clean up with a new one.
    let mut cleanup_client = LdapClient::new(ldap_config()?).await?;
    cleanup_client.delete(&uid, base).await?;

    assert!(
        auth_result.is_err(),
        "Expected an error for the closed connection, got: {auth_result:?}"
    );

    Ok(())
}

/***************
 *  Utilities  *
 ***************/

// Some of these utilities are even public because of cargo's test module limitations.

/// Can be used to generate random names for things to avoid clashes.
fn append_random_id(beginning: &str) -> String {
    let mut rng = rand::rng();
    // A few in milliard are plenty unlikely to collide.
    let random_id: u32 = rng.random_range(0..1000000000);
    format!("{beginning} {random_id}")
}

/// Generate a random LDAP compatible uid and return it's string representation.
fn random_uid() -> String {
    // v4 is random.
    Uuid::new_v4()
        .as_hyphenated()
        // No idea whether LDAP actually cares about the case?
        .encode_lower(&mut Uuid::encode_buffer())
        .to_owned()
}

/// Convert a password to the type that `authenticate` takes.
fn non_empty(password: &str) -> anyhow::Result<&NonEmptyStr> {
    NonEmptyStr::from_str(password).ok_or_else(|| anyhow!("The password is empty."))
}

/// Create a minimal user entry `uid={uid},{base}`.
async fn create_test_user(client: &mut LdapClient, uid: &str, base: &str) -> anyhow::Result<()> {
    let data = vec![
        (
            "objectClass",
            HashSet::from(["organizationalPerson", "inetorgperson", "top", "person"]),
        ),
        ("uid", HashSet::from([uid])),
        ("cn", HashSet::from(["Test"])),
        ("sn", HashSet::from(["User"])),
    ];

    client.create(uid, base, data).await?;

    Ok(())
}

/// Check whether a user with `uid` exists directly under `base`.
async fn user_exists(client: &mut LdapClient, uid: &str, base: &str) -> anyhow::Result<bool> {
    let filter = EqFilter::from("uid".to_string(), uid.to_string());
    let user: Result<User, Error> = client
        .search(base, Scope::OneLevel, &filter, vec!["cn", "sn", "uid"])
        .await;

    match user {
        Ok(_) => Ok(true),
        Err(Error::NotFound(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Check that `result` is an `Error::Update` with the LDAP result code `expected_rc`.
fn expect_update_error(result: Result<(), Error>, expected_rc: u32) -> anyhow::Result<()> {
    match result {
        Err(Error::Update(_, LdapError::LdapResult { result })) if result.rc == expected_rc => {
            Ok(())
        }
        other => Err(anyhow!(
            "Expected Error::Update with result code {expected_rc}, got: {other:?}"
        )),
    }
}

/// Check that `result` is an `Error::Delete` with the LDAP result code `expected_rc`.
fn expect_delete_error(result: Result<(), Error>, expected_rc: u32) -> anyhow::Result<()> {
    match result {
        Err(Error::Delete(_, LdapError::LdapResult { result })) if result.rc == expected_rc => {
            Ok(())
        }
        other => Err(anyhow!(
            "Expected Error::Delete with result code {expected_rc}, got: {other:?}"
        )),
    }
}

/// Get ldap configuration for connecting to the test server.
pub fn ldap_config() -> anyhow::Result<LdapConfig> {
    let config = LdapConfig {
        bind_dn: String::from("cn=manager"),
        bind_password: String::from("password"),
        ldap_url: Url::parse("ldap://localhost:1389/dc=example,dc=com")?,
        connection_settings: None,
    };

    Ok(config)
}

/// Print out traces in tests.
///
/// It's perhaps best not to overuse this, as it's quite verbose.
/// You can add it to the start of test you wish to investigate.
fn enable_tracing_subscriber() {
    static ONCE: Once = Once::new();

    // Tests are run in parallel and might try to set the subscriber multiple times.
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
            .with_max_level(Level::TRACE)
            .init();
    });
}
