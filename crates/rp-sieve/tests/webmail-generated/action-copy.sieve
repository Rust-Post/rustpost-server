# rustpost-rules v1 sha256=b14a5ffc335cac1c0a320601dae12acad6963419f86e4e41d68519b56de9b8de
# {"rules":[{"id":"r00001","name":"Copy","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"copy","mailboxId":"M14","path":"Archive/Lists"}],"stop":false}]}

require ["copy", "fileinto", "mailboxid"];

# Rule 1: Copy
if address :all :contains "from" "news@" {
    fileinto :copy :mailboxid "M14" "Archive/Lists";
}
