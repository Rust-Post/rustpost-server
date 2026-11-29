# rustpost-rules v1 sha256=d430e585aa52905eb4d85d68b8e9b9a0ef62b4f5d7259e5f6113470befbdc0a0
# {"rules":[{"id":"r0671","name":"Mailer","enabled":true,"match":"all","conditions":[{"field":"header","name":"X-Mailer","op":"exists"}],"exceptions":[],"actions":[{"type":"keyword","value":"Project-X"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: Mailer
if exists "X-Mailer" {
    addflag "project-x";
    stop;
}
