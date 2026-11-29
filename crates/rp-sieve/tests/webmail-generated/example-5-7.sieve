# rustpost-rules v1 sha256=db907af8ee50584069806a4b33d916094803a68c2f51613ce4041933e3bcab6d
# {"rules":[{"id":"r7f3a","name":"Newsletters","enabled":true,"match":"all","conditions":[{"field":"listId","op":"contains","value":"news.example.org"}],"exceptions":[],"actions":[{"type":"markRead"},{"type":"move","mailboxId":"M12","path":"Newsletters"}],"stop":true}]}

require ["fileinto", "imap4flags", "mailboxid"];

# Rule 1: Newsletters
if header :contains "list-id" "news.example.org" {
    addflag "\\Seen";
    fileinto :mailboxid "M12" "Newsletters";
    stop;
}
