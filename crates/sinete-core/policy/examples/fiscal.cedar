// The fiscal team may log in to e-CAC with the company's certificates on
// weekdays from 08:00 to 18:59, only with a second factor.
@id("fiscal-ecac-business-hours")
permit (
  principal in Group::"fiscal",
  action == Action::"tls_client_auth",
  resource in CertGroup::"company"
)
when {
  context.app == App::"br/ecac" &&
  context.local_time.weekday >= 1 && context.local_time.weekday <= 5 &&
  context.local_time.hour >= 8 && context.local_time.hour < 19 &&
  context.auth.mfa
};

// No certificate is ever used from outside Brazil, or from an unknown
// location.
@id("forbid-outside-br")
forbid (principal, action, resource)
unless { context.source_country == "BR" };
