/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.nio.ByteBuffer;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

public class TestStream extends Http2TestBase {

    /*
     * https://bz.apache.org/bugzilla/show_bug.cgi?id=61120
     */
    @Test
    public void testPathParam() throws Exception {

        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "pathparam", new PathParam());
        ctxt.addServletMappingDecoded("/pathparam", "pathparam");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3,
                "/pathparam;jsessionid=" + PathParam.EXPECTED_SESSION_ID);
        writeFrame(frameHeader, headersPayload);

        readSimpleGetResponse();

        Assert.assertEquals(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[200]\n" +
                "3-Header-[content-type]-[text/plain;charset=UTF-8]\n" +
                "3-Header-[date]-[Wed, 11 Nov 2015 19:18:42 GMT]\n" +
                "3-HeadersEnd\n" +
                "3-Body-2\n" +
                "3-EndOfStream\n", output.getTrace());
    }


    /*
     * CVE-2017-7675. The :path must be normalized before it is mapped so that
     * a dot segment can not be used to reach a different resource.
     */
    @Test
    public void testPathNormalized() throws Exception {
        configureAndStartProtectedWebApplication();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/foo/../simple");
        writeFrame(frameHeader, headersPayload);

        readSimpleGetResponse();

        Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
    }


    @Test
    public void testSecurityConstraint() throws Exception {
        doTestSecurityConstraint("/protected/secret");
    }


    /*
     * CVE-2017-7675. Security constraints must not be bypassed with a
     * specially crafted :path.
     */
    @Test
    public void testSecurityConstraintBypassDotDot() throws Exception {
        doTestSecurityConstraint("/foo/../protected/secret");
    }


    @Test
    public void testSecurityConstraintBypassEncodedDotDot() throws Exception {
        doTestSecurityConstraint("/foo/%2e%2e/protected/secret");
    }


    @Test
    public void testSecurityConstraintBypassDot() throws Exception {
        doTestSecurityConstraint("/./protected/secret");
    }


    @Test
    public void testSecurityConstraintBypassDoubleSlash() throws Exception {
        doTestSecurityConstraint("//protected/secret");
    }


    @Test
    public void testSecurityConstraintBypassPathParameter() throws Exception {
        doTestSecurityConstraint("/protected;x=y/secret");
    }


    @Test
    public void testSecurityConstraintBypassWithQueryString() throws Exception {
        doTestSecurityConstraint("/foo/../protected/secret?a=b");
    }


    private void doTestSecurityConstraint(String path) throws Exception {
        configureAndStartProtectedWebApplication();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, path);
        writeFrame(frameHeader, headersPayload);

        readResponse(3);

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.startsWith(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[403]\n"));
    }


    private void configureAndStartProtectedWebApplication() throws Exception {
        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        // Anything not explicitly mapped (including /protected/*) is handled
        // by this servlet unless the security constraint blocks the request
        Tomcat.addServlet(ctxt, "default", new OkServlet());
        ctxt.addServletMappingDecoded("/", "default");

        SecurityCollection collection = new SecurityCollection("Protected", "");
        collection.addPatternDecoded("/protected/*");
        SecurityConstraint constraint = new SecurityConstraint();
        constraint.addAuthRole("Any");
        constraint.addCollection(collection);
        ctxt.addConstraint(constraint);

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
    }


    private void readResponse(int streamId) throws Exception {
        String endOfStream = streamId + "-EndOfStream\n";
        while (!output.getTrace().contains(endOfStream)) {
            parser.readFrame(true);
        }
    }


    private static final class OkServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response)
                throws ServletException, IOException {

            response.setContentType("text/plain");
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write("OK");
        }
    }


    private static final class PathParam extends HttpServlet {

        private static final long serialVersionUID = 1L;

        public static final String EXPECTED_SESSION_ID = "0123456789ABCDEF";

        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response)
                throws ServletException, IOException {

            response.setContentType("text/plain");
            response.setCharacterEncoding("UTF-8");

            if (EXPECTED_SESSION_ID.equals(request.getRequestedSessionId())) {
                response.getWriter().write("OK");
            } else {
                response.getWriter().write("FAIL");
            }
        }
    }
}
