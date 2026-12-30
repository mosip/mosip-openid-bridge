package io.mosip.kernel.authcodeflowproxy.api.service;

import io.mosip.kernel.openid.bridge.api.service.LoginService;

/**
 * @author Aravindhan A
 *
 */
public interface LoginServiceV2 extends LoginService{

	String loginV2(String redirectURI, String state, String uiLocales);

	/**
	 * Builds the URL that ends the user's session at the IdP.
	 *
	 * @param token       access token of the user
	 * @param redirectURI URL to return to after the logout
	 * @param idToken     ID token of the user, or null if it is not available
	 * @return the logout URL
	 */
	String logoutUser(String token, String redirectURI, String idToken);

}
