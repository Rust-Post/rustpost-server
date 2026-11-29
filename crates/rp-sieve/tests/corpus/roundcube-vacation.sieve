require ["vacation","date","relational"];
# rule:[Vacation]
if allof (currentdate :value "ge" "date" "2026-12-20", currentdate :value "le" "date" "2027-01-04")
{
	vacation :days 7 :addresses ["me@example.org","alias@example.org"] :subject "Out of office" :from "me@example.org" "I am away until 4 January.";
}
