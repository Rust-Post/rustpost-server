# rustpost-rules v1 sha256=fd3704d198b7e69d904e90fd432ad65abe19fc314de093e03c2f41cdf9f1c04d
# {"rules":[{"id":"r00001","name":"Several actions","enabled":true,"match":"all","conditions":[{"field":"from","op":"contains","value":"news@"}],"exceptions":[],"actions":[{"type":"forward","to":["ana@elsewhere.example"],"keepCopy":true},{"type":"copy","mailboxId":"M14","path":"Archive/Lists"},{"type":"markRead"},{"type":"move","mailboxId":"M12","path":"Newsletters"},{"type":"keyword","value":"Project-X"},{"type":"flag"}],"stop":true}]}

require ["copy", "fileinto", "imap4flags", "mailboxid"];

# Rule 1: Several actions
if address :all :contains "from" "news@" {
    addflag "\\Seen";
    addflag "project-x";
    addflag "\\Flagged";
    fileinto :copy :mailboxid "M14" "Archive/Lists";
    fileinto :mailboxid "M12" "Newsletters";
    redirect :copy "ana@elsewhere.example";
    stop;
}
