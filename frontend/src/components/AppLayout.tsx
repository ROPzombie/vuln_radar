import { Badge, Button, Divider, Group, Menu, Modal, NavLink, Title } from "@mantine/core";
import {
  IconActivityHeartbeat,
  IconArrowsExchange,
  IconBuilding,
  IconChevronDown,
  IconCloudDownload,
  IconEyeOff,
  IconFileText,
  IconKey,
  IconListDetails,
  IconLogout,
  IconMail,
  IconNews,
  IconPackages,
  IconRadar,
  IconSearch,
  IconUsers,
} from "@tabler/icons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Outlet, useNavigate, useRouterState } from "@tanstack/react-router";
import { type JSX, type ReactNode, useState } from "react";

import { logout, sessionQuery } from "../api/session";
import { ChangePassword } from "./ChangePassword";
import { MailSettings } from "./MailSettings";

type NavPath =
  | "/"
  | "/findings"
  | "/software"
  | "/mapping"
  | "/lookup"
  | "/news"
  | "/sources"
  | "/sites"
  | "/admin/users"
  | "/admin/rapid7"
  | "/admin/no-check"
  | "/admin/news"
  | "/admin/audit";

interface Item {
  to: NavPath;
  label: string;
  icon: ReactNode;
  adminOnly?: boolean;
}

const ICON = { size: 18, stroke: 1.6 };

const ITEMS: Item[] = [
  { to: "/news", label: "News", icon: <IconNews {...ICON} /> },
  { to: "/", label: "Radar", icon: <IconRadar {...ICON} /> },
  { to: "/findings", label: "Findings", icon: <IconListDetails {...ICON} /> },
  { to: "/software", label: "Software", icon: <IconPackages {...ICON} /> },
  { to: "/mapping", label: "Mapping review", icon: <IconArrowsExchange {...ICON} /> },
  { to: "/lookup", label: "Lookup", icon: <IconSearch {...ICON} /> },
  { to: "/sources", label: "Sources", icon: <IconActivityHeartbeat {...ICON} /> },
  { to: "/sites", label: "Sites", icon: <IconBuilding {...ICON} /> },
];

const ADMIN_ITEMS: Item[] = [
  { to: "/admin/users", label: "Users", icon: <IconUsers {...ICON} />, adminOnly: true },
  { to: "/admin/rapid7", label: "Rapid7 import", icon: <IconCloudDownload {...ICON} />, adminOnly: true },
  { to: "/admin/no-check", label: "No Rapid7 check", icon: <IconEyeOff {...ICON} />, adminOnly: true },
  { to: "/admin/news", label: "News setup", icon: <IconNews {...ICON} />, adminOnly: true },
  { to: "/admin/audit", label: "Audit log", icon: <IconFileText {...ICON} />, adminOnly: true },
];

function NavItem({ item, pathname }: { item: Item; pathname: string }): JSX.Element {
  return (
    <NavLink
      label={item.label}
      leftSection={item.icon}
      active={item.to === "/" ? pathname === "/" : pathname.startsWith(item.to)}
      renderRoot={(props) => <Link to={item.to} {...props} />}
    />
  );
}

export function AppLayout(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [signingOut, setSigningOut] = useState(false);
  const [changingPassword, setChangingPassword] = useState(false);
  const [choosingMail, setChoosingMail] = useState(false);

  async function signOut() {
    setSigningOut(true);
    try {
      await logout(queryClient);
    } finally {
      setSigningOut(false);
      await navigate({ to: "/login", search: {} });
    }
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <Group gap="xs">
          <IconRadar size={24} stroke={1.6} color="var(--mantine-color-blue-6)" />
          <Title order={4}>bgk-vuln-radar</Title>
        </Group>
        {session && (
          <Group gap="sm">
            {session.user.is_admin && (
              <Badge size="sm" variant="light">
                admin
              </Badge>
            )}
            <Menu position="bottom-end" withinPortal>
              <Menu.Target>
                <Button variant="subtle" size="xs" rightSection={<IconChevronDown size={14} />} loading={signingOut}>
                  {session.user.display_name}
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                {session.user.auth_source === "local" && (
                  <Menu.Item
                    leftSection={<IconKey size={16} />}
                    onClick={() => {
                      setChangingPassword(true);
                    }}
                  >
                    Change password
                  </Menu.Item>
                )}
                <Menu.Item
                  leftSection={<IconMail size={16} />}
                  onClick={() => {
                    setChoosingMail(true);
                  }}
                >
                  E-mail notifications
                </Menu.Item>
                <Menu.Item leftSection={<IconLogout size={16} />} onClick={() => void signOut()}>
                  Sign out
                </Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        )}
      </header>
      <nav className="app-nav" aria-label="Main">
        {ITEMS.map((item) => (
          <NavItem key={item.to} item={item} pathname={pathname} />
        ))}
        {session?.user.is_admin && (
          <>
            <Divider my="sm" label="Administration" labelPosition="left" />
            {ADMIN_ITEMS.map((item) => (
              <NavItem key={item.to} item={item} pathname={pathname} />
            ))}
          </>
        )}
      </nav>
      <main className="app-main">
        <Outlet />
      </main>
      <Modal
        opened={changingPassword}
        onClose={() => {
          setChangingPassword(false);
        }}
        title="Change password"
      >
        <ChangePassword
          onDone={() => {
            setChangingPassword(false);
          }}
        />
      </Modal>
      <Modal
        opened={choosingMail}
        onClose={() => {
          setChoosingMail(false);
        }}
        title="E-mail notifications"
        size="lg"
      >
        {choosingMail && <MailSettings />}
      </Modal>
    </div>
  );
}
