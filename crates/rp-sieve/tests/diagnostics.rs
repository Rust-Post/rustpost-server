//! One script per diagnostic code and runtime code, with its position.

mod common;

use common::*;
use rp_sieve::*;

#[test]
fn every_error_code_with_its_position() {
    let small = CompileLimits {
        max_nodes: 3,
        ..CompileLimits::DEFAULT
    };
    let cases: &[(&str, Code, u32, u32, &CompileLimits)] = &[
        (
            "keep;\r\n  keep ];",
            Code::Syntax,
            2,
            8,
            &CompileLimits::DEFAULT,
        ),
        (
            "keep;\r\n  if header \"a",
            Code::UnterminatedString,
            2,
            13,
            &CompileLimits::DEFAULT,
        ),
        (
            "  /* x",
            Code::UnterminatedComment,
            1,
            3,
            &CompileLimits::DEFAULT,
        ),
        (
            "require \"encoded-character\";\r\nif header :is \"a\" \"${unicode:110000}\" {}",
            Code::BadEncodedCharacter,
            2,
            19,
            &CompileLimits::DEFAULT,
        ),
        (
            "if true {\r\n  frobnicate;\r\n}",
            Code::UnknownCommand,
            2,
            3,
            &CompileLimits::DEFAULT,
        ),
        (
            "if anyof (true, frob) {}",
            Code::UnknownTest,
            1,
            17,
            &CompileLimits::DEFAULT,
        ),
        (
            "if header :frob \"a\" \"b\" {}",
            Code::UnknownTag,
            1,
            11,
            &CompileLimits::DEFAULT,
        ),
        (
            "if header :comparator \"i;x\" \"a\" \"b\" {}",
            Code::UnknownComparator,
            1,
            23,
            &CompileLimits::DEFAULT,
        ),
        (
            "if true { fileinto \"x\"; }",
            Code::MissingRequire,
            1,
            11,
            &CompileLimits::DEFAULT,
        ),
        (
            "require [\"fileinto\", \"nope\"];",
            Code::UnsupportedExtension,
            1,
            22,
            &CompileLimits::DEFAULT,
        ),
        (
            "redirect \"nobody\";",
            Code::BadArgument,
            1,
            10,
            &CompileLimits::DEFAULT,
        ),
        (
            "keep;\r\nrequire \"fileinto\";",
            Code::MisplacedCommand,
            2,
            1,
            &CompileLimits::DEFAULT,
        ),
        (
            "require \"vacation-seconds\"; vacation :days 1 :seconds 1 \"x\";",
            Code::IncompatibleArguments,
            1,
            46,
            &CompileLimits::DEFAULT,
        ),
        (
            "if header \"a\" \"bbbb\" {}",
            Code::TooLarge,
            1,
            15,
            &CompileLimits {
                max_string: 3,
                ..CompileLimits::DEFAULT
            },
        ),
        (
            "if true { if true {} }",
            Code::TooDeep,
            1,
            19,
            &CompileLimits {
                max_depth: 1,
                ..CompileLimits::DEFAULT
            },
        ),
        ("keep; keep; keep; keep;", Code::TooManyNodes, 1, 19, &small),
        (
            "require \"variables\"; set \"a\" \"\"; set \"b\" \"\"; set \"c\" \"\";",
            Code::TooManyVariables,
            1,
            50,
            &CompileLimits {
                max_variables: 2,
                ..CompileLimits::DEFAULT
            },
        ),
    ];
    for (script, code, line, column, limits) in cases {
        let e = match compile(script, Extensions::ALL, limits) {
            Ok(_) => panic!("compiles: {script}"),
            Err(e) => e,
        };
        assert_eq!(
            (e[0].code, e[0].line, e[0].column),
            (*code, *line, *column),
            "{script}: {e:?}"
        );
        assert!(!e[0].message.is_empty());
        assert!(!code.is_warning());
    }
    let e = compile_run(
        "redirect \"a@example.org\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap_err();
    assert_eq!(
        (e[0].code, e[0].line, e[0].column),
        (Code::NotAllowedInRun, 1, 1)
    );
}

#[test]
fn every_warning_code_with_its_position() {
    let w = warnings(
        "redirect \"a@x.example\"; redirect \"b@x.example\"; redirect \"c@x.example\";\r\nredirect \"d@x.example\"; redirect \"e@x.example\";",
    );
    assert_eq!(
        (w[0].code, w[0].line, w[0].column),
        (Code::RedirectLimit, 2, 25)
    );
    let w = warnings("require \"vacation\";\r\nvacation :days 99 \"x\";");
    assert_eq!(
        (w[0].code, w[0].line, w[0].column),
        (Code::VacationClamped, 2, 10)
    );
    let c = compile(
        "require \"fileinto\";\r\nfileinto \"Nope\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap();
    let w = c.script.mailbox_warnings(&TestMailboxes::standard());
    assert_eq!(
        (w[0].code, w[0].line, w[0].column),
        (Code::UnknownMailbox, 2, 10)
    );
    for code in [
        Code::RedirectLimit,
        Code::VacationClamped,
        Code::UnknownMailbox,
    ] {
        assert!(code.is_warning());
    }
}

#[test]
fn every_runtime_code() {
    let mut r = Run::new(MESSAGE_A);
    r.max_steps = 3;
    let e = r.run("keep; keep; keep; keep;").error.unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::Budget, 19));
    r.max_steps = DEFAULT_MAX_STEPS;
    r.max_actions = 1;
    let e = r.run("keep; discard;").error.unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::TooManyActions, 7));
    r.max_actions = DEFAULT_MAX_ACTIONS;
    let e = r
        .run("require \"reject\"; keep; reject \"no\";")
        .error
        .unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::IncompatibleActions, 25));
    let e = r
        .run("require \"variables\"; set \"to\" \"not an address\"; redirect \"${to}\";")
        .error
        .unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::BadAddress, 49));
    let e = r
        .run("require [\"variables\", \"fileinto\"]; fileinto \"a/${nothing}\";")
        .error
        .unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::BadMailboxName, 36));
    let e = r
        .run("require \"vacation\"; vacation \"a\"; vacation \"b\";")
        .error
        .unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::DuplicateVacation, 35));
    assert_eq!(RuntimeCode::Loop.as_str(), "loop");
}

#[test]
fn codes_are_the_snake_case_of_section_5_6() {
    let all = [
        (Code::Syntax, "syntax"),
        (Code::UnterminatedString, "unterminated_string"),
        (Code::UnterminatedComment, "unterminated_comment"),
        (Code::BadEncodedCharacter, "bad_encoded_character"),
        (Code::UnknownCommand, "unknown_command"),
        (Code::UnknownTest, "unknown_test"),
        (Code::UnknownTag, "unknown_tag"),
        (Code::UnknownComparator, "unknown_comparator"),
        (Code::MissingRequire, "missing_require"),
        (Code::UnsupportedExtension, "unsupported_extension"),
        (Code::BadArgument, "bad_argument"),
        (Code::MisplacedCommand, "misplaced_command"),
        (Code::IncompatibleArguments, "incompatible_arguments"),
        (Code::TooLarge, "too_large"),
        (Code::TooDeep, "too_deep"),
        (Code::TooManyNodes, "too_many_nodes"),
        (Code::TooManyVariables, "too_many_variables"),
        (Code::NotAllowedInRun, "not_allowed_in_run"),
        (Code::RedirectLimit, "redirect_limit"),
        (Code::VacationClamped, "vacation_clamped"),
        (Code::UnknownMailbox, "unknown_mailbox"),
    ];
    for (code, name) in all {
        assert_eq!(code.as_str(), name);
        assert_eq!(code.to_string(), name);
    }
}
