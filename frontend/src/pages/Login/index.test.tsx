import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { getLDAPStatus } from "src/api/backend/ldap";
import { changeLocale } from "src/locale";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Login from "./index";

const { login } = vi.hoisted(() => ({ login: vi.fn() }));

vi.mock("src/api/backend/ldap", () => ({ getLDAPStatus: vi.fn() }));
vi.mock("src/context", () => ({ useAuthState: () => ({ login }) }));
vi.mock("src/hooks", () => ({
	useHealth: () => ({ data: { version: { major: 2, minor: 17, revision: 1 } } }),
}));
vi.mock("src/components", () => ({
	Page: ({ children }: { children: ReactNode }) => children,
	Button: ({ children, type }: { children: ReactNode; type: "button" | "submit" }) => (
		<button type={type}>{children}</button>
	),
	LocalePicker: () => null,
	ThemeSwitcher: () => null,
}));

describe("Login provider", () => {
	beforeEach(() => {
		changeLocale("en");
		vi.mocked(getLDAPStatus).mockReset();
		login.mockReset();
		login.mockResolvedValue(undefined);
	});

	afterEach(() => {
		cleanup();
		vi.useRealTimers();
	});

	it("defaults to Active Directory when LDAP is enabled", async () => {
		vi.mocked(getLDAPStatus).mockResolvedValue({ enabled: true });
		render(<Login />);

		expect(await screen.findByRole("combobox")).toHaveValue("ldap");
		const username = screen.getByPlaceholderText("Domain username");
		expect(username).toHaveAttribute("type", "text");
		fireEvent.change(username, { target: { value: "alice" } });
		fireEvent.change(screen.getByPlaceholderText("Password"), { target: { value: "example-password" } });
		fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
		await waitFor(() => expect(login).toHaveBeenCalledWith("alice", "example-password", "ldap"));
	});

	it("allows switching back to a local account", async () => {
		vi.mocked(getLDAPStatus).mockResolvedValue({ enabled: true });
		render(<Login />);

		const provider = await screen.findByRole("combobox");
		fireEvent.change(provider, { target: { value: "local" } });
		expect(provider).toHaveValue("local");
		const email = screen.getByPlaceholderText("Email address");
		expect(email).toHaveAttribute("type", "email");
		fireEvent.change(email, { target: { value: "admin@example.test" } });
		fireEvent.change(screen.getByPlaceholderText("Password"), { target: { value: "example-password" } });
		fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
		await waitFor(() => expect(login).toHaveBeenCalledWith("admin@example.test", "example-password", "local"));
	});

	it("keeps local sign-in when LDAP is disabled", async () => {
		vi.mocked(getLDAPStatus).mockResolvedValue({ enabled: false });
		render(<Login />);

		expect(await screen.findByPlaceholderText("Email address")).toBeVisible();
		expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
	});

	it("keeps local sign-in when the status request fails", async () => {
		vi.mocked(getLDAPStatus).mockRejectedValue(new Error("Unavailable"));
		render(<Login />);

		expect(await screen.findByPlaceholderText("Email address")).toBeVisible();
		expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
	});

	it("falls back to local sign-in after five seconds and ignores late status responses", async () => {
		vi.useFakeTimers();
		let resolveStatus: (status: { enabled: boolean }) => void = () => {
			throw new Error("Status request not started");
		};
		vi.mocked(getLDAPStatus).mockReturnValue(
			new Promise((resolve) => {
				resolveStatus = resolve;
			}),
		);
		render(<Login />);

		expect(screen.getByRole("status")).toBeVisible();
		expect(screen.queryByPlaceholderText("Email address")).not.toBeInTheDocument();
		act(() => {
			vi.advanceTimersByTime(5000);
		});

		const email = screen.getByPlaceholderText("Email address");
		fireEvent.change(email, { target: { value: "admin@example.test" } });
		await act(async () => {
			resolveStatus({ enabled: true });
		});
		expect(email).toHaveValue("admin@example.test");
		expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
	});
});
