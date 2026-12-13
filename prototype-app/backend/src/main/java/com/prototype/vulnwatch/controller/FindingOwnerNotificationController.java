package com.prototype.vulnwatch.controller;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.FindingQueryService;
import com.prototype.vulnwatch.service.MaliciousOwnerNotificationService;
import com.prototype.vulnwatch.service.WorkspaceService;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Whether a finding's owner team was told about it (malicious-package owner email, tenant V101). Readable by every
 * member who can read the finding; 404 when the finding is not in the workspace.
 */
@RestController
@RequestMapping("/api/findings")
public class FindingOwnerNotificationController {

    private final WorkspaceService workspaceService;
    private final FindingQueryService findingQueryService;
    private final MaliciousOwnerNotificationService notifications;

    public FindingOwnerNotificationController(WorkspaceService workspaceService, FindingQueryService findingQueryService,
                                              MaliciousOwnerNotificationService notifications) {
        this.workspaceService = workspaceService;
        this.findingQueryService = findingQueryService;
        this.notifications = notifications;
    }

    @GetMapping("/{findingId}/owner-notifications")
    public List<MaliciousOwnerNotificationService.NotificationView> ownerNotifications(@PathVariable UUID findingId) {
        Tenant tenant = workspaceService.getWorkspace();
        if (findingQueryService.listEntitiesByTenantAndIds(tenant, List.of(findingId)).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found");
        }
        return notifications.forFinding(findingId);
    }
}
