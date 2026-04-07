/**
 * AppSidebar — Main navigation sidebar for the cybersecurity dashboard.
 * Contains links to all 5 tools/sections.
 */
import { LayoutDashboard, KeyRound, ShieldAlert, Lock, ScanSearch, Shield, Bot, Crosshair } from "lucide-react";
import { NavLink } from "@/components/NavLink";
import { useLocation } from "react-router-dom";
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarHeader,
  SidebarFooter,
  useSidebar,
} from "@/components/ui/sidebar";

/* Navigation items — each maps to a route */
const navItems = [
  { title: "Dashboard", url: "/", icon: LayoutDashboard },
  { title: "Password Checker", url: "/password-checker", icon: KeyRound },
  { title: "Phishing Detector", url: "/phishing-detector", icon: ShieldAlert },
  { title: "Encryption Tool", url: "/encryption-tool", icon: Lock },
  { title: "Security Check", url: "/security-check", icon: ScanSearch },
  { title: "AI Assistant", url: "/ai-assistant", icon: Bot },
  { title: "Threat Analyzer", url: "/threat-analyzer", icon: Crosshair },
];

export function AppSidebar() {
  const { state } = useSidebar();
  const collapsed = state === "collapsed";
  const location = useLocation();

  return (
    <Sidebar collapsible="icon">
      {/* Brand / Logo area */}
      <SidebarHeader className="border-b border-border px-4 py-4">
        <div className="flex items-center gap-3">
          <Shield className="h-7 w-7 text-primary shrink-0" />
          {!collapsed && (
            <span className="text-lg font-semibold tracking-tight text-foreground">
              CyberGuard
            </span>
          )}
        </div>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel className="text-muted-foreground uppercase text-xs tracking-wider">
            Navigation
          </SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {navItems.map((item) => {
                const active = location.pathname === item.url;
                return (
                  <SidebarMenuItem key={item.title}>
                    <SidebarMenuButton asChild>
                      <NavLink
                        to={item.url}
                        end
                        className="transition-colors hover:bg-sidebar-accent"
                        activeClassName="bg-sidebar-accent text-primary font-medium"
                      >
                        <item.icon className={`mr-2 h-4 w-4 shrink-0 ${active ? "text-primary" : "text-muted-foreground"}`} />
                        {!collapsed && <span>{item.title}</span>}
                      </NavLink>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                );
              })}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      {/* Footer — version indicator */}
      <SidebarFooter className="border-t border-border px-4 py-3">
        {!collapsed && (
          <p className="text-xs text-muted-foreground font-mono">v1.0.0 — Phase 1</p>
        )}
      </SidebarFooter>
    </Sidebar>
  );
}
