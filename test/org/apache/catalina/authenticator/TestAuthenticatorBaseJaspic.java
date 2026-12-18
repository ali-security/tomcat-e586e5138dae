/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.callback.CallerPrincipalCallback;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.RegistrationListener;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for the Jakarta Authentication (JASPIC) handling in
 * {@link AuthenticatorBase}.
 */
public class TestAuthenticatorBaseJaspic extends TomcatBaseTest {

    private static final String MODULE_KEY = "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    private static final String USER_HEADER = "X-Test-User";
    private static final String PASSWORD_HEADER = "X-Test-Password";

    // Web application specific options passed to each ServerAuthModule
    private static final String APP_CONTEXT_OPTION = "test.appContext";
    private static final String USER_OPTION = "test.user";
    private static final String PASSWORD_OPTION = "test.password";

    // The web application each ServerAuthModule was initialised for
    private static final List<String> INITIALISED_APP_CONTEXTS = new CopyOnWriteArrayList<>();
    // The web application of each ServerAuthModule that cleaned a Subject
    private static final List<String> CLEANED_SUBJECT_APP_CONTEXTS = new CopyOnWriteArrayList<>();

    private final List<String> registrationIDs = new ArrayList<>();


    @Before
    public void clearRecords() {
        INITIALISED_APP_CONTEXTS.clear();
        CLEANED_SUBJECT_APP_CONTEXTS.clear();
    }


    @After
    public void removeRegistrations() {
        for (String registrationID : registrationIDs) {
            AuthConfigFactory.getFactory().removeRegistration(registrationID);
        }
        registrationIDs.clear();
    }


    /*
     * CVE-2024-52316. A ServerAuthContext that fails with an exception
     * without setting an HTTP status code must not result in a successful
     * (200) response.
     */
    @Test
    public void testValidateRequestAuthException() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        tomcat.start();

        // This version of AuthConfigFactoryImpl only matches exact
        // layer/appContext registrations so register for this context.
        registerProvider(TesterServerAuthModuleException.class, getAppContext(ctx));

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/", bc, null);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    /*
     * CVE-2026-75973. When several web applications share a
     * SimpleAuthConfigProvider, each one must use its own ServerAuthConfig
     * (and therefore its own web application specific configuration) rather
     * than the one created for the first web application to authenticate a
     * request.
     *
     * This version of AuthConfigFactoryImpl only matches exact
     * layer/appContext registrations so the same provider instance is
     * registered for each web application rather than as the default
     * provider.
     */
    @Test
    public void testSharedProviderUsesServerAuthConfigOfEachContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterServlet());

        tomcat.start();

        AuthConfigProvider provider = createProvider(TesterServerAuthModulePassword.class);
        registerProvider(provider, getAppContext(ctxA));
        registerProvider(provider, getAppContext(ctxB));

        // The first request initialises JASPIC for /a
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA", "passwordA"));
        // /b must use its own configuration: a user of /a is not a user of /b
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doRequest("/b", "userA", "passwordA"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB", "passwordB"));
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doRequest("/a", "userB", "passwordB"));
    }


    /*
     * The ServerAuthConfig, and with it the ServerAuthModule instances, is
     * created once per web application and then re-used, for requests that
     * are authenticated by the Authenticator and for calls to
     * HttpServletRequest.authenticate().
     */
    @Test
    public void testServerAuthConfigCreatedOncePerContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterAuthenticateServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterAuthenticateServlet());

        tomcat.start();

        AuthConfigProvider provider = createProvider(TesterServerAuthModulePassword.class);
        registerProvider(provider, getAppContext(ctxA));
        registerProvider(provider, getAppContext(ctxB));

        for (int i = 0; i < 3; i++) {
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA", "passwordA"));
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB", "passwordB"));
        }

        Assert.assertEquals(2, INITIALISED_APP_CONTEXTS.size());
        Assert.assertTrue(INITIALISED_APP_CONTEXTS.contains(getAppContext(ctxA)));
        Assert.assertTrue(INITIALISED_APP_CONTEXTS.contains(getAppContext(ctxB)));
    }


    /*
     * HttpServletRequest.logout() must clean the Subject with the
     * ServerAuthConfig of the web application.
     */
    @Test
    public void testLogoutUsesServerAuthConfigOfContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterLogoutServlet());

        tomcat.start();

        AuthConfigProvider provider = createProvider(TesterServerAuthModulePassword.class);
        registerProvider(provider, getAppContext(ctxA));
        registerProvider(provider, getAppContext(ctxB));

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA", "passwordA"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB", "passwordB"));

        Assert.assertEquals(Collections.singletonList(getAppContext(ctxB)),
                CLEANED_SUBJECT_APP_CONTEXTS);
    }


    /*
     * A change of the provider registration must be picked up by the
     * Authenticator even though it caches the ServerAuthConfig.
     */
    @Test
    public void testProviderRegistrationChange() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        registerProvider(createProvider(TesterServerAuthModulePassword.class), getAppContext(ctx));

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA", "passwordA"));

        // Replace the registration
        registerProvider(createProvider(TesterServerAuthModuleDeny.class), getAppContext(ctx));
        // This version of AuthConfigFactoryImpl does not notify registered
        // listeners of registration changes so notify the Authenticator as
        // the factory would.
        ((RegistrationListener) ctx.getAuthenticator()).notify("HttpServlet", getAppContext(ctx));

        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doRequest("/a", "userA", "passwordA"));
    }


    /*
     * If the provider cannot create a ServerAuthConfig the request fails with
     * a 500 response and the ServerAuthConfig is created again for the next
     * request.
     */
    @Test
    public void testServerAuthConfigFailureIsRetried() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, TesterServerAuthModulePassword.class.getName());
        registerProvider(new TesterFailOnceAuthConfigProvider(properties), getAppContext(ctx));

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, createHeaders("userA", "passwordA"), null);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertFalse(bc.toString(), bc.toString().contains("Exception"));

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA", "passwordA"));
    }


    private Context addContext(Tomcat tomcat, String contextPath, HttpServlet servlet) {
        Context ctx = tomcat.addContext(contextPath, null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");
        return ctx;
    }


    private static String getAppContext(Context ctx) {
        return ctx.getServletContext().getVirtualServerName() + " " +
                ctx.getServletContext().getContextPath();
    }


    private int doRequest(String contextPath, String user, String password) throws IOException {
        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, createHeaders(user, password), null);
        if (rc == HttpServletResponse.SC_OK) {
            Assert.assertEquals("OK", bc.toString());
        }
        return rc;
    }


    private static Map<String,List<String>> createHeaders(String user, String password) {
        Map<String,List<String>> reqHeaders = new HashMap<>();
        reqHeaders.put(USER_HEADER, Collections.singletonList(user));
        reqHeaders.put(PASSWORD_HEADER, Collections.singletonList(password));
        return reqHeaders;
    }


    private static AuthConfigProvider createProvider(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        return new TesterPerContextAuthConfigProvider(properties);
    }


    private void registerProvider(Class<? extends ServerAuthModule> moduleClass, String appContext) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        registerProvider(new SimpleAuthConfigProvider(properties, null), appContext);
    }


    private void registerProvider(AuthConfigProvider provider, String appContext) {
        String registrationID = AuthConfigFactory.getFactory().registerConfigProvider(provider, "HttpServlet",
                appContext, "Test");
        if (!registrationIDs.contains(registrationID)) {
            registrationIDs.add(registrationID);
        }
    }


    public abstract static class TesterServerAuthModuleBase implements ServerAuthModule {

        protected CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    public static class TesterServerAuthModuleException extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            // Fail without setting an HTTP status code
            throw new AuthException();
        }
    }


    /*
     * Validates the user name and password from the request headers against
     * the single user of the web application the module was configured for.
     */
    public static class TesterServerAuthModulePassword extends TesterServerAuthModuleBase {

        private String appContext;
        private String validUser;
        private String validPassword;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            super.initialize(requestPolicy, responsePolicy, handler, options);
            appContext = (String) options.get(APP_CONTEXT_OPTION);
            validUser = (String) options.get(USER_OPTION);
            validPassword = (String) options.get(PASSWORD_OPTION);
            INITIALISED_APP_CONTEXTS.add(appContext);
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();

            String user = request.getHeader(USER_HEADER);
            String password = request.getHeader(PASSWORD_HEADER);
            if (validUser != null && validUser.equals(user) &&
                    validPassword != null && validPassword.equals(password)) {
                try {
                    handler.handle(new Callback[] { new CallerPrincipalCallback(clientSubject, user) });
                } catch (IOException | UnsupportedCallbackException e) {
                    AuthException ae = new AuthException();
                    ae.initCause(e);
                    throw ae;
                }
                return AuthStatus.SUCCESS;
            }

            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            CLEANED_SUBJECT_APP_CONTEXTS.add(appContext);
        }
    }


    /*
     * Rejects every request.
     */
    public static class TesterServerAuthModuleDeny extends TesterServerAuthModulePassword {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }
    }


    /*
     * Configures the ServerAuthModules with web application specific
     * settings: the web application and its single valid user. The valid user
     * of the web application with context path /x is userX with password
     * passwordX.
     */
    public static class TesterPerContextAuthConfigProvider extends SimpleAuthConfigProvider {

        public TesterPerContextAuthConfigProvider(Map<String,String> properties) {
            super(properties, null);
        }

        @Override
        protected ServerAuthConfig createServerAuthConfig(String layer, String appContext,
                CallbackHandler handler, Map<String,String> properties) {
            Map<String,String> contextProperties = new HashMap<>();
            if (properties != null) {
                contextProperties.putAll(properties);
            }
            String name = appContext.substring(appContext.lastIndexOf('/') + 1).toUpperCase(Locale.ENGLISH);
            contextProperties.put(APP_CONTEXT_OPTION, appContext);
            contextProperties.put(USER_OPTION, "user" + name);
            contextProperties.put(PASSWORD_OPTION, "password" + name);
            return super.createServerAuthConfig(layer, appContext, handler, contextProperties);
        }
    }


    /*
     * Fails to create a ServerAuthConfig on the first call.
     */
    public static class TesterFailOnceAuthConfigProvider extends TesterPerContextAuthConfigProvider {

        private final AtomicBoolean failed = new AtomicBoolean(false);

        public TesterFailOnceAuthConfigProvider(Map<String,String> properties) {
            super(properties);
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext, CallbackHandler handler)
                throws AuthException {
            if (failed.compareAndSet(false, true)) {
                throw new AuthException();
            }
            return super.getServerAuthConfig(layer, appContext, handler);
        }
    }


    /*
     * Authenticates the request (again) with HttpServletRequest.authenticate().
     */
    public static class TesterAuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print("OK");
            }
        }
    }


    /*
     * Logs the authenticated user out with HttpServletRequest.logout().
     */
    public static class TesterLogoutServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.logout();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }
}
