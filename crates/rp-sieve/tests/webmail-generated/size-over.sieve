# rustpost-rules v1 sha256=ea5337e1d7bdce9f4482788142d247c9b6b66db0bdbc636b6f78478ed7093c04
# {"rules":[{"id":"r00001","name":"Larger than 5 MB","enabled":true,"match":"all","conditions":[{"field":"size","op":"over","bytes":5242880}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags"];

# Rule 1: Larger than 5 MB
if size :over 5242880 {
    addflag "\\Seen";
}
