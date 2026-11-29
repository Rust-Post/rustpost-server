# rustpost-rules v1 sha256=3ab71d24a24e0aceb32deb02eb8b531d129c298f3a17a78f6bba06e47a3e9503
# {"rules":[{"id":"r17c0","name":"Mailer contains","enabled":true,"match":"all","conditions":[{"field":"header","name":"X-Mailer","op":"contains","value":"Outlook"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["fileinto", "mailboxid"];

# Rule 1: Mailer contains
if header :contains "X-Mailer" "Outlook" {
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
