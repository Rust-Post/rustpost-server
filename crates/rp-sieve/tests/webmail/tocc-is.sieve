# rustpost-rules v1 sha256=598afd37f97f3d338ed0deb42a7ded9da96876486eee2344b28a1bedb55f4e88
# {"rules":[{"id":"r2188","name":"Team","enabled":true,"match":"all","conditions":[{"field":"toCc","op":"is","value":"team@example.org"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["fileinto", "mailboxid"];

# Rule 1: Team
if address :all :is ["to", "cc"] "team@example.org" {
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
