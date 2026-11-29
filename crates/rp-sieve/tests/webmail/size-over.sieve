# rustpost-rules v1 sha256=da53f012510f0f7d8ee8cfd6ea396e73fab7604a81ae2a9a63bbd2f48eb1c1ad
# {"rules":[{"id":"rf4e2","name":"Big","enabled":true,"match":"all","conditions":[{"field":"size","op":"over","bytes":5242880}],"exceptions":[],"actions":[{"type":"flag"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: Big
if size :over 5242880 {
    addflag "\\Flagged";
    stop;
}
