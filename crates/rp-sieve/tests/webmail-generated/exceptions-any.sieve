# rustpost-rules v1 sha256=efc9f27f8f6e99964cf42e7d41d1dbce74ff84d30df66d3b69a8e54b3224210e
# {"rules":[{"id":"r00001","name":"Any with exceptions","enabled":true,"match":"any","conditions":[{"field":"from","op":"contains","value":"a@"},{"field":"from","op":"contains","value":"b@"}],"exceptions":[{"field":"attachment","op":"is","value":true}],"actions":[{"type":"markRead"}],"stop":false}]}

require ["imap4flags", "vnd.rustpost.attachment"];

# Rule 1: Any with exceptions
if allof (anyof (address :all :contains "from" "a@", address :all :contains "from" "b@"), not anyof (hasattachment)) {
    addflag "\\Seen";
}
