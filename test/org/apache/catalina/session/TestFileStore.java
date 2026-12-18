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
package org.apache.catalina.session;

import java.io.File;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

public class TestFileStore extends LoggingBaseTest {

    private static final String SESSION_ID = "ABCDEF0123456789";
    private static final String OTHER_SESSION_ID = "0123456789ABCDEF";
    private static final String FILE_EXT = ".session";


    @Test
    public void testSaveAndLoad() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), "store");
        FileStore store = createStore(storeDir);

        store.save(createSession(store, SESSION_ID));
        Assert.assertTrue(new File(storeDir, SESSION_ID + FILE_EXT).isFile());
        Assert.assertEquals(1, store.getSize());

        Session loaded = store.load(SESSION_ID);
        Assert.assertNotNull(loaded);
        Assert.assertEquals(SESSION_ID, loaded.getIdInternal());

        store.remove(SESSION_ID);
        Assert.assertFalse(new File(storeDir, SESSION_ID + FILE_EXT).exists());
    }


    @Test
    public void testLoadPathTraversal() throws Exception {
        doTestLoadPathTraversal("evil");
    }


    /*
     * A directory that shares the storage directory name as a prefix (e.g.
     * "store-evil" next to "store") must not be treated as being inside the
     * storage directory.
     */
    @Test
    public void testLoadPathTraversalSiblingPrefix() throws Exception {
        doTestLoadPathTraversal("store-evil");
    }


    private void doTestLoadPathTraversal(String evilDirName) throws Exception {
        // An attacker controlled file that is outside of the storage directory
        File evilDir = new File(getTemporaryDirectory(), evilDirName);
        FileStore evilStore = createStore(evilDir);
        evilStore.save(createSession(evilStore, SESSION_ID));
        Assert.assertTrue(new File(evilDir, SESSION_ID + FILE_EXT).isFile());

        FileStore store = createStore(new File(getTemporaryDirectory(), "store"));

        // The session ID must not be able to reference (and deserialize) a
        // file outside of the storage directory
        Assert.assertNull(store.load("../" + evilDirName + "/" + SESSION_ID));
    }


    @Test
    public void testRemovePathTraversal() throws Exception {
        doTestRemovePathTraversal("evil");
    }


    @Test
    public void testRemovePathTraversalSiblingPrefix() throws Exception {
        doTestRemovePathTraversal("store-evil");
    }


    private void doTestRemovePathTraversal(String evilDirName) throws Exception {
        File evilDir = new File(getTemporaryDirectory(), evilDirName);
        FileStore evilStore = createStore(evilDir);
        evilStore.save(createSession(evilStore, SESSION_ID));
        File evilFile = new File(evilDir, SESSION_ID + FILE_EXT);
        Assert.assertTrue(evilFile.isFile());

        FileStore store = createStore(new File(getTemporaryDirectory(), "store"));

        store.remove("../" + evilDirName + "/" + SESSION_ID);
        Assert.assertTrue(evilFile.isFile());
    }


    @Test
    public void testSavePathTraversal() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), "store");
        FileStore store = createStore(storeDir);

        store.save(createSession(store, "../" + SESSION_ID));
        Assert.assertFalse(new File(getTemporaryDirectory(), SESSION_ID + FILE_EXT).exists());
    }


    @Test
    public void testSavePathTraversalSiblingPrefix() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), "store");
        FileStore store = createStore(storeDir);

        File evilDir = new File(getTemporaryDirectory(), "store-evil");
        Assert.assertTrue(evilDir.mkdirs());

        store.save(createSession(store, "../store-evil/" + SESSION_ID));
        Assert.assertFalse(new File(evilDir, SESSION_ID + FILE_EXT).exists());
    }


    /*
     * The session ID provided by the client reaches the Store via
     * PersistentManager.findSession() -> swapIn() -> Store.load().
     */
    @Test
    public void testPersistentManagerSwapInPathTraversal() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), "store");
        File evilDir = new File(getTemporaryDirectory(), "store-evil");

        // A valid session persisted in the storage directory
        FileStore validStore = createStore(storeDir);
        validStore.save(createSession(validStore, OTHER_SESSION_ID));
        Assert.assertTrue(new File(storeDir, OTHER_SESSION_ID + FILE_EXT).isFile());

        // An attacker controlled file outside of the storage directory
        FileStore evilStore = createStore(evilDir);
        evilStore.save(createSession(evilStore, SESSION_ID));
        Assert.assertTrue(new File(evilDir, SESSION_ID + FILE_EXT).isFile());

        PersistentManager manager = new PersistentManager();
        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);
        manager.setContext(context);

        FileStore store = new FileStore();
        store.setDirectory(storeDir.getAbsolutePath());
        manager.setStore(store);

        manager.start();
        try {
            // Sessions in the storage directory are swapped in
            Session session = manager.findSession(OTHER_SESSION_ID);
            Assert.assertNotNull(session);
            Assert.assertEquals(OTHER_SESSION_ID, session.getIdInternal());

            // Files outside of the storage directory are not
            Assert.assertNull(manager.findSession("../store-evil/" + SESSION_ID));
        } finally {
            manager.stop();
        }
    }


    private static FileStore createStore(File directory) {
        Context context = new TesterContext();
        StandardManager manager = new StandardManager();
        manager.setContext(context);

        FileStore store = new FileStore();
        store.setDirectory(directory.getAbsolutePath());
        store.setManager(manager);
        return store;
    }


    private static Session createSession(FileStore store, String id) {
        StandardSession session = new StandardSession(store.getManager());
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(60);
        session.setId(id, false);
        return session;
    }
}
