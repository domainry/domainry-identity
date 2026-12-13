package identityprovider

import "net/http"

func UseOIDCTestHTTPClient(client *http.Client) func() {
	previous := callbackHTTPClient
	callbackHTTPClient = client
	return func() { callbackHTTPClient = previous }
}
