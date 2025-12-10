/**
 * Copyright (C) 2018 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.db;

import io.bastillion.manage.util.DBUtils;
import io.bastillion.manage.util.EncryptionUtil;

import java.security.GeneralSecurityException;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;

/**
 * DAO to manage multiple Amazon Resource Names for client API calls
 */
public class IAMRoleDB {

    private IAMRoleDB() {}

    /**
     * Retrieve all IAM Roles (multiple ARN support)
     *
     * @return List of decrypted ARNs
     */
    public static List<String> getIAMRoles() throws SQLException, GeneralSecurityException {

        List<String> arnList = new ArrayList<>();

        Connection con = DBUtils.getConn();
        PreparedStatement stmt = con.prepareStatement("SELECT arn FROM iam_role");
        ResultSet rs = stmt.executeQuery();

        while (rs.next()) {
            arnList.add(EncryptionUtil.decrypt(rs.getString("arn")));
        }

        DBUtils.closeRs(rs);
        DBUtils.closeStmt(stmt);
        DBUtils.closeConn(con);

        return arnList;
    }


    /**
     * Retrieve all IAM Roles with IDs (useful for UI updates)
     */
    public static List<IAMRoleRecord> getIAMRoleRecords() throws SQLException, GeneralSecurityException {
        List<IAMRoleRecord> roles = new ArrayList<>();

        Connection con = DBUtils.getConn();
        PreparedStatement stmt = con.prepareStatement("SELECT id, arn FROM iam_role");
        ResultSet rs = stmt.executeQuery();

        while (rs.next()) {
            roles.add(new IAMRoleRecord(
                    rs.getInt("id"),
                    EncryptionUtil.decrypt(rs.getString("arn"))
            ));
        }

        DBUtils.closeRs(rs);
        DBUtils.closeStmt(stmt);
        DBUtils.closeConn(con);

        return roles;
    }


    /**
     * Insert a new ARN (always adds a new row)
     *
     * @param arn encrypted Amazon resource name
     */
    public static void insertIAMRole(String arn) throws SQLException, GeneralSecurityException {

        Connection con = DBUtils.getConn();

        PreparedStatement stmt =
                con.prepareStatement("INSERT INTO iam_role (arn) VALUES (?)");

        stmt.setString(1, EncryptionUtil.encrypt(arn.trim()));
        stmt.execute();

        DBUtils.closeStmt(stmt);
        DBUtils.closeConn(con);
    }


    /**
     * Update a specific IAM Role by ID
     *
     * @param id  row ID in table
     * @param arn new ARN value (encrypted)
     */
    public static void updateIAMRole(int id, String arn)
            throws SQLException, GeneralSecurityException {

        Connection con = DBUtils.getConn();

        PreparedStatement stmt =
                con.prepareStatement("UPDATE iam_role SET arn = ? WHERE id = ?");

        stmt.setString(1, EncryptionUtil.encrypt(arn.trim()));
        stmt.setInt(2, id);
        stmt.execute();

        DBUtils.closeStmt(stmt);
        DBUtils.closeConn(con);
    }


    /**
     * Delete a specific ARN by ID
     */
    public static void deleteIAMRole(int id) throws SQLException {

        Connection con = DBUtils.getConn();

        PreparedStatement stmt =
                con.prepareStatement("DELETE FROM iam_role WHERE id = ?");

        stmt.setInt(1, id);
        stmt.execute();

        DBUtils.closeStmt(stmt);
        DBUtils.closeConn(con);
    }


    /**
     * Convenience method: Save always inserts a new ARN
     */
    public static void saveIAMRole(String arn)
            throws SQLException, GeneralSecurityException {
        insertIAMRole(arn);
    }


    /**
     * Simple record model for returning rows
     */
    public static class IAMRoleRecord {
        public int id;
        public String arn;

        public IAMRoleRecord(int id, String arn) {
            this.id = id;
            this.arn = arn;
        }
    }
}
