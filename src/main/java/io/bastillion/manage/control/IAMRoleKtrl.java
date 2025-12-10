/**
 * Copyright (C) 2013 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.control;

import com.amazonaws.auth.AWSStaticCredentialsProvider;
import com.amazonaws.regions.Regions;
import com.amazonaws.services.ec2.AmazonEC2;
import com.amazonaws.services.ec2.AmazonEC2ClientBuilder;
import io.bastillion.common.util.AppConfig;
import io.bastillion.manage.db.IAMRoleDB;
import io.bastillion.manage.db.PrivateKeyDB;
import io.bastillion.manage.util.AWSClientConfig;
import loophole.mvc.annotation.Kontrol;
import loophole.mvc.annotation.MethodType;
import loophole.mvc.annotation.Model;
import loophole.mvc.annotation.Validate;
import loophole.mvc.base.BaseKontroller;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Action to set AWS IAM Role ARNs (multi-role support)
 */
public class IAMRoleKtrl extends BaseKontroller {

    private static final Logger log = LoggerFactory.getLogger(AppConfig.class);

    @Model(name = "publicKey")
    static String publicKey;

    // Changed from String → List<String>
    @Model(name = "arnList")
    List<String> arnList = new ArrayList<>();

    static {
        try {
            publicKey = PrivateKeyDB.getApplicationKey().getPublicKey();
        } catch (SQLException | GeneralSecurityException ex) {
            log.error(ex.toString(), ex);
        }
    }

    public IAMRoleKtrl(HttpServletRequest request, HttpServletResponse response) {
        super(request, response);
    }

    /**
     * Load all IAM role ARNs for display
     */
    @Kontrol(path = "/manage/viewIAMRole", method = MethodType.GET)
    public String viewIAMRole() throws ServletException {
        try {
            arnList = IAMRoleDB.getIAMRoles(); // Fetch all stored ARNs
            getRequest().setAttribute("arnList", arnList);
        } catch (SQLException | GeneralSecurityException ex) {
            log.error(ex.toString(), ex);
            throw new ServletException(ex.toString(), ex);
        }
        return "/manage/set_iam_role.html";
    }


    /**
     * Save multiple IAM role ARNs
     */
    @Kontrol(path = "/manage/saveIAMRole", method = MethodType.POST)
    public String saveIAMRole() throws ServletException {
        try {
            // Convert raw text to list (if textbox contains comma-separated ARNs)
            String raw = getRequest().getParameter("arnList");
            if (raw != null) {
                arnList = Arrays.stream(raw.split("\\r?\\n"))
                                .map(String::trim)
                                .filter(s -> !s.isEmpty())
                                .toList();
            }

            // Delete existing and re-insert all roles
            IAMRoleDB.clearAllIAMRoles();

            for (String arn : arnList) {
                IAMRoleDB.saveIAMRole(arn);
            }

        } catch (SQLException | GeneralSecurityException ex) {
            log.error(ex.toString(), ex);
            throw new ServletException(ex.toString(), ex);
        }

        getRequest().setAttribute("success", true);
        return "/manage/set_iam_role.html";
    }


    /**
     * Validate multiple ARNs
     */
    @Validate(input = "/manage/set_iam_role.html")
    public void validateSaveIAMRole() {

        String raw = getRequest().getParameter("arnList");

        if (raw == null || raw.trim().isEmpty()) {
            addFieldError("arnList", "At least one ARN is required.");
            return;
        }

        List<String> inputList = Arrays.stream(raw.split("\\r?\\n"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();

        if (inputList.isEmpty()) {
            addFieldError("arnList", "At least one ARN is required.");
            return;
        }

        // Validate each ARN
        for (String arn : inputList) {
            try {
                AmazonEC2 service = AmazonEC2ClientBuilder.standard()
                        .withCredentials(new AWSStaticCredentialsProvider(AWSClientConfig.getCredentials(arn)))
                        .withRegion(Regions.DEFAULT_REGION)
                        .withClientConfiguration(AWSClientConfig.getClientConfig())
                        .build();

                // Validate by calling any AWS API
                service.describeKeyPairs();

            } catch (GeneralSecurityException | SQLException ex) {
                log.error(ex.toString(), ex);
                addError("Failed to validate ARN: " + arn);
            }
        }
    }

}
