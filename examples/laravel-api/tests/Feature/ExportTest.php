<?php

namespace Tests\Feature;

use App\Models\Export;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Gate;
use Laravel\Sanctum\Sanctum;
use Tests\TestCase;

class ExportTest extends TestCase
{
    use RefreshDatabase;

    public function test_health_is_public(): void
    {
        $this->getJson('/health')->assertOk()->assertJson(['status' => 'ok']);
    }

    public function test_excluded_summary_is_public(): void
    {
        $this->getJson('/exports/public-summary')->assertOk();
    }

    // tsumikai: verifies CTL-AUTHN on GET /exports/mine
    public function test_mine_rejects_anonymous_callers(): void
    {
        $this->getJson('/exports/mine')->assertStatus(401);
    }

    // tsumikai: verifies CTL-AUTHN on GET /exports/mine
    public function test_mine_accepts_a_token(): void
    {
        Sanctum::actingAs(User::factory()->create(['tenant_id' => 'tenant-a']));
        $this->getJson('/exports/mine')->assertOk();
    }

    // tsumikai: verifies CTL-AUTHN on GET /exports/{export}
    public function test_show_rejects_anonymous_callers(): void
    {
        $this->getJson('/exports/1')->assertStatus(401);
    }

    // tsumikai: verifies CTL-AUTHN on GET /admin/exports
    public function test_group_route_rejects_anonymous_callers(): void
    {
        $this->getJson('/admin/exports')->assertStatus(401);
    }

    // tsumikai: verifies CTL-AUTHZ on DELETE /admin/exports/{export}
    // tsumikai: verifies CTL-AUTHN on DELETE /admin/exports/{export}
    public function test_destroy_denies_an_authenticated_user_without_permission(): void
    {
        $export = Export::factory()->create(['tenant_id' => 'tenant-a']);
        Gate::define('delete', fn (User $user, Export $record) => $user->is_admin);
        Sanctum::actingAs(User::factory()->create(['tenant_id' => 'tenant-a', 'is_admin' => false]));

        $this->deleteJson("/admin/exports/{$export->id}")->assertStatus(403);
        $this->assertDatabaseHas('exports', ['id' => $export->id]);
    }

    // tsumikai: verifies CTL-TENANT-ISOLATION on GET /exports/{export}
    public function test_show_denies_another_tenants_export(): void
    {
        $export = Export::factory()->create(['tenant_id' => 'tenant-b']);
        Sanctum::actingAs(User::factory()->create(['tenant_id' => 'tenant-a']));

        $this->getJson("/exports/{$export->id}")->assertNotFound();
    }
}
