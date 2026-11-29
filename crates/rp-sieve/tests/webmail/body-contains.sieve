# rustpost-rules v1 sha256=7a165ba6e8649727b8f7d3dcb33789ceefdf000ccc45bca407cde458f401c2be
# {"rules":[{"id":"r834c","name":"Unsubscribe","enabled":true,"match":"all","conditions":[{"field":"body","op":"contains","value":"unsubscribe"}],"exceptions":[],"actions":[{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["body", "fileinto", "mailboxid"];

# Rule 1: Unsubscribe
if body :text :contains "unsubscribe" {
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
