# rustpost-rules v1 sha256=9f13699c243b6f174f1d42207b88f38206b9983e8c5c3728aa23e84aaec3507d
# {"rules":[{"id":"rc74f","name":"Small","enabled":true,"match":"all","conditions":[{"field":"size","op":"under","bytes":1024}],"exceptions":[],"actions":[{"type":"markRead"}],"stop":true}]}

require ["imap4flags"];

# Rule 1: Small
if size :under 1024 {
    addflag "\\Seen";
    stop;
}
